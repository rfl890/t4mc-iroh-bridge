use std::any::Any;
use std::io;
use kanal::{AsyncReceiver, Receiver, Sender};
use anyhow::{anyhow, bail};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use iroh::endpoint::presets::{N0};
use jni::{jni_mangle, EnvUnowned};
use jni::errors::Error;
use jni::objects::{JClass, JString};
use jni::sys::{jlong, jshort};
use n0_error::StdResultExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::select;
use tokio_util::sync::CancellationToken;
use crate::MessageType::{MsgEndpointId, MsgError, MsgReady, MsgShutdownRequested, MsgSuccess};

static ALPN: &[u8] = b"t4mc";

#[derive(thiserror::Error, Debug)]
#[error(transparent)]
pub struct AnyhowStdError(#[from] anyhow::Error);

impl From<jni::errors::Error> for AnyhowStdError {
    fn from(value: Error) -> Self {
        AnyhowStdError(anyhow!(value))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MessageType {
    MsgEndpointId,
    MsgSuccess,
    MsgError,
    MsgShutdownRequested,
    MsgReady
}

struct EndpointIdMessage {
    endpoint_id: EndpointId
}

struct ErrorMessage {
    error: anyhow::Error
}

#[derive(Debug)]
struct Message {
    ty: MessageType,
    data: Box<dyn Any + Send>
}

fn cancel_token<T>(token: CancellationToken) -> impl Fn(T) -> T {
    move |x| {
        token.cancel();
        x
    }
}

async fn copy_to_noq(
    mut from: impl AsyncRead + Unpin,
    mut send: noq::SendStream,
    token: CancellationToken,
) -> io::Result<u64> {
    select! {
        res = tokio::io::copy(&mut from, &mut send) => {
            let size = res?;
            send.finish()?;
            Ok(size)
        }
        _ = token.cancelled() => {
            // send a reset to the other side immediately
            send.reset(0u8.into()).ok();
            Err(io::Error::other("cancelled"))
        }
    }
}

async fn copy_from_noq(
    mut recv: noq::RecvStream,
    mut to: impl AsyncWrite + Unpin,
    token: CancellationToken,
) -> io::Result<u64> {
    tokio::select! {
        res = tokio::io::copy(&mut recv, &mut to) => {
            Ok(res?)
        },
        _ = token.cancelled() => {
            recv.stop(0u8.into()).ok();
            Err(io::Error::other("cancelled"))
        }
    }
}

async fn forward_bidi(
    from1: impl AsyncRead + Send + Sync + Unpin + 'static,
    to1: impl AsyncWrite + Send + Sync + Unpin + 'static,
    from2: noq::RecvStream,
    to2: noq::SendStream,
) -> n0_error::Result<()> {
    let token1 = CancellationToken::new();
    let token2 = token1.clone();
    let forward_from_stdin = tokio::spawn(async move {
        copy_to_noq(from1, to2, token1.clone())
            .await
            .map_err(cancel_token(token1))
    });
    let forward_to_stdout = tokio::spawn(async move {
        copy_from_noq(from2, to1, token2.clone())
            .await
            .map_err(cancel_token(token2))
    });
    forward_to_stdout.await.anyerr()?.anyerr()?;
    forward_from_stdin.await.anyerr()?.anyerr()?;
    Ok(())
}

fn iroh_proxy_worker(key: SecretKey, alpn: Vec<u8>, address: String, ticket: String, port: u16, tx: &Sender<Message>, rx: &AsyncReceiver<Message>) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let mut alpns = Vec::<Vec<u8>>::new();
    alpns.insert(0, alpn.to_vec());

    rt
        .block_on(async || -> anyhow::Result<()> {
            let endpoint = Endpoint::builder(N0).secret_key(key).alpns(alpns).bind().await?;
            let endpoint_id = match EndpointId::from_z32(&*ticket) {
                Ok(id) => id,
                Err(e) => bail!(e)
            };
            let addr = EndpointAddr::from(endpoint_id);

            tx.send(Message { ty: MsgEndpointId, data: Box::new(EndpointIdMessage { endpoint_id: endpoint.addr().id }) }).unwrap();

            let tcp_listener = tokio::net::TcpListener::bind(format!("{}:{}", address, port)).await?;

            tx.send(Message { ty: MsgReady, data: Box::new(()) }).unwrap();

            loop {
                let incoming = select! {
                    message = rx.recv() => {
                        match message {
                            Ok(message) => {
                                if message.ty != MsgShutdownRequested {
                                    return Err(anyhow!("invalid message"));
                                }
                            }
                            Err(e) => {
                                return Err(anyhow!(e));
                            }
                        }

                        break;
                    },
                    incoming = tcp_listener.accept() => incoming
                }?;

                let endpoint = endpoint.clone();
                let addr = addr.clone();

                let our_alpn = alpn.clone();

                tokio::spawn(async move || -> anyhow::Result<()> {
                    let (tcp_recv, tcp_send) = incoming.0.into_split();
                    let connection = match endpoint.connect(addr, &*our_alpn).await {
                        Ok(id) => id,
                        Err(e) => bail!(e)
                    };

                    let (endpoint_send, endpoint_recv) = connection
                        .open_bi()
                        .await?;

                    forward_bidi(tcp_recv, tcp_send, endpoint_recv, endpoint_send).await?;

                    Ok(())
                }());
            }
            Ok(())
        }())?;
    Ok(())
}

fn tcp_proxy_worker(key: SecretKey, alpn: Vec<u8>, address: String, port: u16, tx: &Sender<Message>, rx: &AsyncReceiver<Message>) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt
        .block_on(async || -> anyhow::Result<()> {
            let endpoint = Endpoint::builder(N0).secret_key(key).alpns(vec![alpn]).bind().await?;
            let addr = endpoint.addr();

            tx.send(Message { ty: MsgEndpointId, data: Box::new(EndpointIdMessage { endpoint_id: addr.id }) }).unwrap();

            loop {
                let incoming = select! {
                    message = rx.recv() => {
                        match message {
                            Ok(message) => {
                                if message.ty != MsgShutdownRequested {
                                    return Err(anyhow!("invalid message"));
                                }
                            }
                            Err(e) => {
                                return Err(anyhow!(e));
                            }
                        }

                        break;
                    },
                    incoming = endpoint.accept() => incoming
                };

                let Some(incoming) = incoming else {
                    break;
                };

                let Ok(connecting) = incoming.accept() else {
                    break;
                };

                let our_address_now = address.clone();

                tokio::spawn(async move || -> anyhow::Result<()> {
                    let connection = connecting.await.unwrap();
                    let result = connection
                        .accept_bi()
                        .await?;

                    let (send_iroh, receive_iroh) = result;

                    let connection = tokio::net::TcpStream::connect(format!("{}:{}", our_address_now, port))
                        .await?;

                    let (read, write) = connection.into_split();
                    let _ = forward_bidi(read, write, receive_iroh, send_iroh).await;

                    Ok(())
                }());
            }
            Ok(())
        }())?;
    Ok(())
}

fn proxy_tcp_to_iroh(address: String, port: u16, key: SecretKey, alpn: Vec<u8>) -> anyhow::Result<Box<(Sender<Message>, Receiver<Message>)>> {
    let (tx, rx) = kanal::bounded::<Message>(0);

    let packaged_mpmc = Box::new((tx.clone(), rx.clone()));

    std::thread::spawn(move || {
        match tcp_proxy_worker(key, alpn, address, port, &tx, &rx.to_async()) {
            Ok(_) => tx.send(Message { ty: MsgSuccess, data: Box::new(()) }).unwrap(),
            Err(err) => tx.send(Message { ty: MsgError, data: Box::new(ErrorMessage { error: err, }) }).unwrap()
        };
    });

    Ok(packaged_mpmc)
}

fn proxy_iroh_to_tcp(address: String, ticket: String, port: u16, key: SecretKey, alpn: Vec<u8>) -> anyhow::Result<Box<(Sender<Message>, Receiver<Message>)>> {
    let (tx, rx) = kanal::bounded::<Message>(0);

    let packaged_mpmc = Box::new((tx.clone(), rx.clone()));

    std::thread::spawn(move || {
        match iroh_proxy_worker(key, alpn, address, ticket, port, &tx, &rx.to_async()) {
            Ok(_) => tx.send(Message { ty: MsgSuccess, data: Box::new(()) }).unwrap(),
            Err(err) => tx.send(Message { ty: MsgError, data: Box::new(ErrorMessage { error: err, }) }).unwrap()
        };
    });

    Ok(packaged_mpmc)
}

#[jni_mangle("cf.rfl890.iroh.IrohBridge")]
pub fn tcp_2_iroh<'caller>(mut unowned_env: EnvUnowned<'caller>, _class: JClass<'caller>, address: JString<'caller>, port: jshort) -> JString<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<_, AnyhowStdError> {
        let key = SecretKey::generate();
        let result = proxy_tcp_to_iroh(address.to_string(), port as u16, key, ALPN.to_vec())?;
        let result_ptr = Box::into_raw(result.clone());
        let (_tx, rx) = (result.0, result.1);

        let msg = rx.recv().unwrap();

        if msg.ty == MsgError {
            let msg = msg.data.downcast::<ErrorMessage>().unwrap();
            return Err(msg.error.into());
        }

        let msg = msg.data.downcast::<EndpointIdMessage>().unwrap();

        // thog dont caare
        Ok(JString::from_str(env, (result_ptr as jlong).to_string() + "_" + &*msg.endpoint_id.to_z32().to_string())?)
    });

    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[jni_mangle("cf.rfl890.iroh.IrohBridge")]
pub fn iroh_2_tcp<'caller>(mut unowned_env: EnvUnowned<'caller>, _class: JClass<'caller>, address: JString<'caller>, ticket: JString<'caller>, port: jshort) -> jlong {
    let outcome = unowned_env.with_env(|_env| -> Result<_, AnyhowStdError> {
        let key = SecretKey::generate();
        let result = proxy_iroh_to_tcp(address.to_string(), ticket.to_string(), port as u16, key, ALPN.to_vec())?;
        let result_ptr = Box::into_raw(result.clone());
        let (_tx, rx) = (result.0, result.1);

        let msg = rx.recv().unwrap();
        if msg.ty == MsgError {
            let msg = msg.data.downcast::<ErrorMessage>().unwrap();
            return Err(msg.error.into());
        }

        let msg = rx.recv().unwrap();
        if msg.ty == MsgError {
            let msg = msg.data.downcast::<ErrorMessage>().unwrap();
            return Err(msg.error.into());
        }

        Ok(result_ptr as jlong)
    });

    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[jni_mangle("cf.rfl890.iroh.IrohBridge")]
pub fn shutdown<'caller>(mut unowned_env: EnvUnowned<'caller>, _class: JClass<'caller>, handle: jlong) {
    let outcome = unowned_env.with_env(|_env| -> Result<_, AnyhowStdError> {
        unsafe {
            let mpmc: Box<(Sender<Message>, Receiver<Message>)> = Box::from_raw(handle as *mut (Sender<Message>, Receiver<Message>));
            let (tx, rx) = (mpmc.0, mpmc.1);
            tx.send(Message { ty: MsgShutdownRequested, data: Box::new(()) }).unwrap();
            let msg = rx.recv().unwrap();
            if msg.ty == MsgError {
                let msg = msg.data.downcast::<ErrorMessage>().unwrap();
                return Err(msg.error.into());
            }
        }

        Ok(())
    });

    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}