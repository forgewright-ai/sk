/* Local family setup. Browser storage holds a non-exportable Web Crypto
   key and a sealed sign-in record. The invitation is only in memory. */
window.sparkPhones = function ($, el, clear, qrSvg, auth, me, scanned) {
  "use strict";
  var secure = location.protocol === "https:", lang = navigator.language || "en";
  var picker = $("language"), panel = $("join"), settings = $("phones"), tick, check;
  var languages = ["en", "pt-BR", "es"];
  try { lang = localStorage.getItem("spark-language") || lang; } catch (_) {}
  lang = /^pt/i.test(lang) ? 1 : /^es/i.test(lang) ? 2 : 0;
  function t(en, pt, es) { return [en, pt, es][lang]; }
  function language() {
    document.documentElement.lang = picker.value = languages[lang];
    document.querySelectorAll("[data-pt]").forEach(function (node) {
      if (lang) node.textContent = node.getAttribute(lang === 1 ? "data-pt" : "data-es");
    });
    $("token").placeholder = t("Personal or admin key", "Chave pessoal ou de administrador", "Clave personal o de administrador");
    $("memory-text").placeholder = t("Remember ...", "Lembrar ...", "Recordar ...");
    $("chat-send").ariaLabel = t("Send", "Enviar", "Enviar");
    $("chat-text").ariaLabel = t("Message", "Mensagem", "Mensaje");
    $("chat-text").placeholder = t("message spark", "mensagem para spark", "mensaje para spark");
    var suggestion = t("What is 2 + 2?", "Quanto \u00e9 2 + 2?", "\u00bfCu\u00e1nto es 2 + 2?");
    document.querySelectorAll("[data-chip]").forEach(function (node) {
      node.textContent = node.dataset.chip = suggestion;
    });
  }
  picker.onchange = function () {
    try { localStorage.setItem("spark-language", picker.value); } catch (_) { return; }
    location.reload();
  };
  language();

  function random(n) {
    return Array.from(crypto.getRandomValues(new Uint8Array(n)), function (b) {
      return ("0" + b.toString(16)).slice(-2);
    }).join("");
  }
  /* Wait for the transaction, not just the request. No localStorage
     fallback. Test a read and decrypt before asking for lasting access. */
  function storage(action, value, slot) {
    return new Promise(function (resolve, reject) {
      var open = indexedDB.open("spark-phones", 1);
      open.onupgradeneeded = function () { open.result.createObjectStore("login"); };
      open.onerror = open.onblocked = reject;
      open.onsuccess = function () {
        var db = open.result;
        try {
          var tx = db.transaction("login", action === "get" ? "readonly" : "readwrite");
          var store = tx.objectStore("login");
          var req;
          if (action === "promote") {
            req = store.get("pending");
            req.onsuccess = function () {
              if (req.result) {
                store.put(req.result, "current");
                store.delete("pending");
              }
            };
          } else req = action === "put" ? store.put(value, slot) : store[action](slot || "current");
          tx.oncomplete = function () { resolve(req.result); };
          tx.onabort = reject;
        } catch (e) { reject(e); }
        db.close();
      };
    });
  }
  async function saved(slot) {
    var item = await storage("get", null, slot);
    if (!item) return null;
    var bytes = await crypto.subtle.decrypt({name:"AES-GCM", iv:item.iv}, item.key, item.box);
    return JSON.parse(new TextDecoder().decode(bytes));
  }
  async function remember(name, secret) {
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var key = await crypto.subtle.generateKey({name:"AES-GCM", length:256}, false, ["encrypt", "decrypt"]);
    var plain = new TextEncoder().encode(JSON.stringify({name:name, secret:secret}));
    var box = await crypto.subtle.encrypt({name:"AES-GCM", iv:iv}, key, plain);
    await storage("put", {key:key, iv:iv, box:box}, "pending");
    if ((await saved("pending")).secret !== secret) throw Error("storage");
  }
  async function post(route, action, data) {
    var res = await fetch("/api/" + route, {method:"POST", credentials:"same-origin", redirect:"error",
      headers:{"Content-Type":"application/json", "X-Spark":"1"},
      body:JSON.stringify(Object.assign({action:action}, data))});
    var result = await res.json();
    if (res.status === 401 && route !== "phone") auth.lost();
    if (!res.ok) throw Error(result.error && result.error.kind || "offline");
    return result;
  }
  function add(box, tag, text, cls) { return box.appendChild(el(tag, cls, text)); }
  function title(box, text) {
    clear(box);
    add(box, "h2", text);
  }
  function hint(box, text) { return add(box, "p", text, "muted"); }
  function button(box, text, run, quiet) {
    var b = add(box, "button", text, quiet ? "quiet" : "primary big");
    b.type = "button";
    b.onclick = async function () {
      b.disabled = true;
      try { await run(); } catch (e) { problem(box, e); }
      b.disabled = false;
    };
    return b;
  }
  function field(box, text, value, hidden) {
    var label = add(box, "label", text);
    var input = add(label, "input");
    input.type = hidden ? "password" : "text";
    input.maxLength = hidden ? 64 : 40;
    input.autocomplete = "off";
    input.spellcheck = false;
    input.value = value || "";
    return input;
  }
  function available(scope) { return scope === "wifi" || scope === "local"; }
  function statusText(scope) {
    if (scope === "wifi") return t("Approved Wi-Fi. This computer processes family chats.",
      "Wi-Fi autorizado. Este computador processa as conversas em fam\u00edlia.",
      "Wi-Fi aprobado. Esta computadora procesa los chats familiares.");
    if (scope === "local") return t("Local chat on this computer only. To connect a phone, approve home Wi-Fi.",
      "Conversa local s\u00f3 neste computador. Para conectar um celular, autorize o Wi-Fi de casa.",
      "Chat local solo en esta computadora. Para conectar un tel\u00e9fono, aprueba la red Wi-Fi de casa.");
    if (scope === "model") return t("Family chat is paused. Ask the owner to check the model on this computer.",
      "A conversa em fam\u00edlia est\u00e1 pausada. Pe\u00e7a a quem fez o convite para conferir o modelo neste computador.",
      "El chat familiar est\u00e1 en pausa. Pide a quien te invit\u00f3 que revise el modelo en esta computadora.");
    if (scope === "guide") return t("Setup guide unavailable. Check the certificate service on the computer.",
      "Guia indispon\u00edvel. Confira o servi\u00e7o de certificados no computador.",
      "Gu\u00eda no disponible. Revisa el servicio de certificados en la computadora.");
    return t("Family chat needs approved home Wi-Fi. Check the computer\u2019s settings.",
      "A conversa em fam\u00edlia requer Wi-Fi autorizado. Confira os ajustes do computador.",
      "El chat familiar requiere una red Wi-Fi aprobada. Revisa los ajustes de la computadora.");
  }
  function problem(box, e) {
    var errors = {
      expired:t("This invitation has ended.", "Este convite terminou.", "Esta invitaci\u00f3n termin\u00f3."),
      denied:t("This access no longer works.", "Este acesso n\u00e3o funciona mais.", "Este acceso ya no funciona."),
      locked:t("You still need your old login or card.", "Use o acesso anterior ou o cart\u00e3o.", "Usa tu acceso anterior o tu tarjeta."),
      busy:t("An invitation is already open.", "J\u00e1 h\u00e1 um convite aberto.", "Ya hay una invitaci\u00f3n abierta."),
      auth:t("Sign in again.", "Entre de novo.", "Vuelve a entrar."),
      network:statusText("network"), model:statusText("model"), guide:statusText("guide"),
      full:t("The device list is full.", "A lista de celulares est\u00e1 cheia.", "La lista de tel\u00e9fonos est\u00e1 llena."),
      personal:t("Use a separate chat account.", "Use outra conta de conversa.", "Usa otra cuenta de chat."),
      invalid:t("Check the name or code.", "Confira o nome ou o c\u00f3digo.", "Comprueba el nombre o el c\u00f3digo."),
      storage:t("This browser could not save access.", "Este navegador n\u00e3o conseguiu guardar o acesso.", "Este navegador no pudo guardar el acceso."),
      store:t("The computer could not save that change.", "O computador n\u00e3o conseguiu salvar a mudan\u00e7a.", "La computadora no pudo guardar el cambio.")
    };
    clearTimeout(tick);
    title(box, errors[e.message] || t("No connection to the computer.", "Sem conex\u00e3o com o computador.", "Sin conexi\u00f3n con la computadora."));
    if (box === panel) {
      button(box, t("See sign-in options", "Ver formas de entrar", "Ver opciones de acceso"), welcome);
    } else button(box, t("Check settings", "Ver ajustes", "Ver ajustes"), load);
  }
  function legacy() {
    panel.hidden = true;
    $("legacy").hidden = false;
    $("token").focus();
  }
  async function welcome(scope) {
    if (!scope) scope = (await post("phone", "scope")).scope;
    picker.disabled = false;
    panel.hidden = false;
    $("legacy").hidden = true;
    title(panel, t("ready to chat?", "vamos conversar?", "\u00bfconversamos?"));
    hint(panel, statusText(scope));
    if (available(scope)) {
      button(panel, t("Join with an invitation", "Usar convite", "Usar invitaci\u00f3n"), join);
    } else {
      button(panel, t("Check again", "Conferir de novo", "Volver a comprobar"), function () { return lost(); });
    }
    hint(panel, t("A previous login may send chats to another server.",
      "O acesso anterior pode enviar conversas a outro servidor.",
      "El acceso anterior puede enviar chats a otro servidor."));
    button(panel, t("Use my previous login", "Usar meu acesso anterior", "Usar mi acceso anterior"), legacy, true);
  }
  async function join() {
    var req = await post("phone", "start");
    picker.disabled = true;
    title(panel, t("compare both screens", "compare as telas", "compara las pantallas"));
    hint(panel, t("Show these numbers to the person at the computer.",
      "Mostre estes n\u00fameros a quem fez o convite.", "Muestra estos n\u00fameros a quien te invit\u00f3."));
    add(panel, "p", req.digits, "digits");
    hint(panel, t("Waiting for approval.", "Aguardando confirma\u00e7\u00e3o.", "Esperando confirmaci\u00f3n."));
    var card, usingCard = false;
    async function poll() {
      try {
        var state = await post("phone", "poll", {ticket:req.ticket});
        if (usingCard) return;
        if (state.approved && !state.locked) return consent(state.name, req.ticket);
        if (state.locked && !card) {
          title(panel, t("open your chats", "abra suas conversas", "abre tus chats"));
          hint(panel, t("On your old phone open settings and approve these numbers, or use your recovery card.",
            "No celular anterior, abra os ajustes e aprove estes n\u00fameros ou use o cart\u00e3o de recupera\u00e7\u00e3o.",
            "En tu otro tel\u00e9fono, abre los ajustes y aprueba estos n\u00fameros o usa tu tarjeta de recuperaci\u00f3n."));
          add(panel, "p", req.digits, "digits");
          card = field(panel, t("Recovery card", "Cart\u00e3o de recupera\u00e7\u00e3o", "Tarjeta de recuperaci\u00f3n"), "", true);
          button(panel, t("Use my card", "Usar meu cart\u00e3o", "Usar mi tarjeta"), function () {
            usingCard = true;
            clearTimeout(tick);
            consent(state.name, req.ticket, card.value);
          });
          hint(panel, t("Lost both? Ask for a new name to start over. Old chats stay locked.",
            "Perdeu os dois? Pe\u00e7a outro nome para recome\u00e7ar. As conversas antigas ficam trancadas.",
            "\u00bfPerdiste ambos? Pide otro nombre para empezar de nuevo. Los chats anteriores quedan cerrados."));
        }
        tick = setTimeout(poll, 1800);
      } catch (e) { problem(panel, e); }
    }
    await poll();
  }
  function consent(name, ticket, card) {
    var scan = !ticket && scanned, box = ticket || scan ? panel : settings;
    title(box, t("is this your phone?", "este celular \u00e9 seu?", "\u00bfes tu tel\u00e9fono?"));
    hint(box, t("This computer reads and answers your messages. Continue only if you trust it.",
      "Este computador l\u00ea e responde \u00e0s suas mensagens. Continue s\u00f3 se confiar nele.",
      "Esta computadora lee y responde tus mensajes. Contin\u00faa solo si conf\u00edas en ella."));
    var label = field(box, t("Phone name", "Nome do celular", "Nombre del tel\u00e9fono"),
      /iphone/i.test(navigator.userAgent) ? "iPhone" : t("My phone", "Meu celular", "Mi tel\u00e9fono"));
    hint(box, t("Anyone who opens this browser can read your chats. Use a regular tab.",
      "Quem abrir este navegador poder\u00e1 ler suas conversas. Use uma aba normal.",
      "Quien abra este navegador podr\u00e1 leer tus chats. Usa una pesta\u00f1a normal."));
    var secret = random(32), sending = false;
    var warning = hint(box, "");
    if (ticket) hint(box, t("Temporary access ends on restart or within 12 hours. Save a card to get back in.",
      "O acesso tempor\u00e1rio termina ao reiniciar ou em at\u00e9 12 horas. Guarde um cart\u00e3o para voltar.",
      "El acceso temporal termina al reiniciar o en 12 horas. Guarda una tarjeta para volver."));
    async function finish(save) {
      if (sending) return;
      sending = true;
      if (save) {
        try { await remember(name, secret); }
        catch (_) {
          sending = false;
          warning.textContent = t("Cannot save access. Try a regular tab or use temporary access.",
            "N\u00e3o foi poss\u00edvel salvar. Use uma aba normal ou entre s\u00f3 desta vez.",
            "No se pudo guardar. Usa una ventana normal o entra solo esta vez.");
          return;
        }
      }
      var data = {label:label.value.trim(), secret:secret, temporary:!save};
      if (ticket) data.ticket = ticket;
      if (card) data.card = card.replace(/\s/g, "").toLowerCase();
      try {
        if (scan) await post("phone", "card", Object.assign(data, {name:name, card:scan.card}));
        else await post(ticket ? "phone" : "my-phone", ticket ? "claim" : "remember", data);
      } catch (e) {
        sending = false;
        if (scan && e.message === "denied") scanned = null;
        if (card !== undefined && (e.message === "locked" || e.message === "denied")) {
          title(box, t("Check your card", "Confira o cart\u00e3o", "Comprueba tu tarjeta"));
          var input = field(box, t("Recovery card", "Cart\u00e3o de recupera\u00e7\u00e3o", "Tarjeta de recuperaci\u00f3n"), "", true);
          button(box, t("Try again", "Tentar de novo", "Reintentar"), function () { consent(name, ticket, input.value); });
          return;
        }
        throw e;
      }
      if (save) {
        try { await storage("promote"); }
        catch (_) { throw Error("storage"); }
      }
      else await storage("delete", null, "pending").catch(function () {});
      picker.disabled = false;
      if (scan) return location.replace("/");
      if (ticket) history.replaceState(null, "", location.pathname);
      title(box, save ? t("saved in this browser", "acesso salvo neste navegador", "acceso guardado en este navegador") :
        t("temporary access", "acesso tempor\u00e1rio", "acceso temporal"));
      hint(box, t("Keep a private recovery card. Without another login, losing access locks your chats.",
        "Guarde um cart\u00e3o de recupera\u00e7\u00e3o. Sem outro acesso, perder este pode trancar suas conversas.",
        "Guarda una tarjeta de recuperaci\u00f3n. Sin otro acceso, perder este puede bloquear tus chats."));
      button(box, t("Open chat", "Abrir conversa", "Abrir chat"), function () { location.replace("/"); });
      button(box, t("Save my card now", "Guardar meu cart\u00e3o agora", "Guardar mi tarjeta ahora"), function () { return recovery(box); }, true);
    }
    button(box, t("Remember this phone", "Entrar e lembrar aqui", "Recordar este tel\u00e9fono"), function () { return finish(true); });
    if (ticket) button(box, t("Just this time", "Entrar s\u00f3 desta vez", "Solo esta vez"), function () { return finish(false); }, true);
  }
  async function recovery(box) {
    var card = random(20), code = (await post("my-phone", "card-link", {card:card})).qr;
    title(box, t("your private card", "seu cart\u00e3o pessoal", "tu tarjeta personal"));
    hint(box, t("Print this card, or photograph it with another phone.",
      "Imprima este cart\u00e3o ou fotografe com outro celular.",
      "Imprime esta tarjeta o fotograf\u00edala con otro tel\u00e9fono."));
    var shown = add(box, "div", "", "print-card");
    add(shown, "strong", "sk / " + me.user);
    if (code.length) {
      add(shown, "div", "", "qr").appendChild(qrSvg(code));
      hint(shown, t("To open your chats again, join the computer\u2019s Wi-Fi and point the phone\u2019s camera at this code.",
        "Para abrir suas conversas de novo, entre no Wi-Fi do computador e aponte a c\u00e2mera do celular para este c\u00f3digo.",
        "Para volver a abrir tus chats, entra en el Wi-Fi de la computadora y apunta la c\u00e1mara del tel\u00e9fono a este c\u00f3digo."));
    }
    hint(shown, t("Anyone with this card can open your chats. With an invitation, you can also type it:",
      "Quem tiver este cart\u00e3o pode abrir suas conversas. Com um convite, voc\u00ea tamb\u00e9m pode digit\u00e1-lo:",
      "Quien tenga esta tarjeta puede abrir tus chats. Con una invitaci\u00f3n, tambi\u00e9n puedes escribirla:"));
    add(shown, "p", card.match(/.{4}/g).join(" "), "mono");
    if (window.print) button(box, t("Print", "Imprimir", "Imprimir"), function () { window.print(); });
    hint(box, t("When you confirm, your old card stops working and phones that scanned it sign out.",
      "Quando voc\u00ea confirmar, o cart\u00e3o anterior deixa de funcionar e os celulares que entraram com ele saem.",
      "Cuando confirmes, tu tarjeta anterior deja de funcionar y los tel\u00e9fonos que entraron con ella salen."));
    button(box, t("I have my card", "J\u00e1 tenho meu cart\u00e3o", "Ya tengo mi tarjeta"), async function () {
      await post("my-phone", "card", {card:card});
      title(box, t("card saved", "cart\u00e3o ativo", "tarjeta activa"));
      button(box, t("Open chat", "Abrir conversa", "Abrir chat"), function () { location.replace("/"); });
    });
    button(box, t("Cancel", "Cancelar", "Cancelar"), function () { location.reload(); }, true);
  }
  var owner = function (action, data) { return post("phones", action, data); };
  function showInvite(invite) {
    title(settings, t("invite", "convite", "invitaci\u00f3n") + " / " + invite.name);
    hint(settings, statusText(invite.scope));
    if (invite.qr.length) add(settings, "div", "", "qr").appendChild(qrSvg(invite.qr));
    if (invite.root) {
      hint(settings, t("The QR opens this setup guide. Enter nothing here.",
        "O QR abre este guia de configura\u00e7\u00e3o. N\u00e3o digite nada aqui.",
        "El QR abre esta gu\u00eda de configuraci\u00f3n. No escribas nada aqu\u00ed."));
      add(settings, "p", invite.link, "mono");
      hint(settings, t("Before installing, compare the full fingerprint in the file details. If unavailable, transfer the file directly or stop.",
        "Antes de instalar, confira a identifica\u00e7\u00e3o completa nos detalhes do arquivo. Se n\u00e3o aparecer, entregue o arquivo diretamente ou pare.",
        "Antes de instalar, compara la huella completa en los detalles del archivo. Si no aparece, entrega el archivo directamente o detente."));
      add(settings, "p", invite.root, "mono");
    }
    hint(settings, t("Sign in only at this secure address. Stop at any security warning.",
      "Entre s\u00f3 neste endere\u00e7o seguro. Pare se houver um aviso de seguran\u00e7a.",
      "Inicia sesi\u00f3n solo en esta direcci\u00f3n segura. Detente si aparece un aviso de seguridad."));
    add(settings, "p", invite.page, "mono");
    var wait = add(settings, "div");
    button(settings, t("Cancel invitation", "Cancelar convite", "Cancelar invitaci\u00f3n"), async function () {
      await owner("cancel", {invitation:invite.invitation});
      load();
    }, true);
    var shown;
    async function poll() {
      try {
        var status = await owner("status");
        if (!wait.isConnected || $("view-config").hidden) return;
        if (status.invitation !== invite.invitation) return load();
        if (status.approved && !shown) {
          shown = status.digits;
          title(wait, t("finish on the phone", "conclua no celular", "termina en el tel\u00e9fono"));
        }
        if (status.digits && !shown) {
          shown = status.digits;
          add(wait, "p", shown, "digits");
          hint(wait, t("Only approve if the phone in front of you shows the same numbers.",
            "S\u00f3 aprove se o celular \u00e0 sua frente mostrar os mesmos n\u00fameros.",
            "Aprueba solo si el tel\u00e9fono que tienes delante muestra los mismos n\u00fameros."));
          button(wait, t("Approve this phone", "Autorizar este celular", "Autorizar este tel\u00e9fono"), async function () {
            await owner("approve", {digits:shown, invitation:invite.invitation});
            title(wait, t("finish on the phone", "conclua no celular", "termina en el tel\u00e9fono"));
          });
        }
        tick = setTimeout(poll, 2000);
      } catch (e) { problem(settings, e); }
    }
    poll();
  }
  async function management() {
    var status = await owner("status", {details:true});
    if (status.active) return showInvite(status);
    hint(settings, statusText(status.scope));
    var name = field(settings, t("Person (lowercase name)", "Pessoa (nome em min\u00fasculas)", "Persona (nombre en min\u00fasculas)"));
    name.autocapitalize = "none";
    if (available(status.scope)) button(settings, t("Create invitation", "Criar convite", "Crear invitaci\u00f3n"), async function () {
      showInvite(await owner("invite", {name:name.value.trim()}));
    });
    button(settings, t("Manage phones", "Gerenciar celulares", "Gestionar tel\u00e9fonos"), async function () {
      var person = name.value.trim();
      var list = await owner("list", {name:person});
      title(settings, person);
      if (!list.devices.length) hint(settings, t("No saved phones.", "Nenhum celular salvo.", "Ning\u00fan tel\u00e9fono guardado."));
      list.devices.forEach(function (row) {
        var label = field(settings, t("Phone", "Celular", "Tel\u00e9fono"), row.label);
        button(settings, t("Rename", "Renomear", "Cambiar nombre"), async function () {
          await owner("rename", {name:person, id:row.id, label:label.value});
          load();
        }, true);
        button(settings, t("Remove phone", "Remover celular", "Quitar tel\u00e9fono"), async function () {
          if (!window.confirm(row.label + " \u2014 " + t("End this phone\u2019s access? Chats stay.", "Encerrar o acesso? As conversas ficam.", "\u00bfQuitar acceso? Los chats se conservan."))) return;
          await owner("remove", {name:person, id:row.id});
          title(settings, t("phone removed", "celular removido", "tel\u00e9fono eliminado"));
          button(settings, t("Back", "Voltar", "Volver"), load);
        }, true);
      });
      if (list.card) button(settings, t("Cancel recovery card", "Cancelar cart\u00e3o de recupera\u00e7\u00e3o", "Cancelar tarjeta de recuperaci\u00f3n"), async function () {
        if (!window.confirm(t("Cancel the card and sign out phones that scanned it? If no other phone is left, these chats stay locked.",
          "Cancelar o cart\u00e3o e desconectar os celulares que entraram com ele? Se n\u00e3o restar outro celular, estas conversas ficam trancadas.",
          "\u00bfCancelar la tarjeta y desconectar los tel\u00e9fonos que entraron con ella? Si no queda otro tel\u00e9fono, estos chats quedan cerrados."))) return;
        await owner("remove", {name:person, id:"card"});
        title(settings, t("card canceled", "cart\u00e3o cancelado", "tarjeta cancelada"));
        button(settings, t("Back", "Voltar", "Volver"), load);
      }, true);
      button(settings, t("Done", "Concluir", "Listo"), load, true);
    }, true);
  }
  function controls() {
    var box = $("owner-power");
    box.hidden = !secure || me.role !== "admin";
    if (box.hidden) return;
    title(box, t("home Wi-Fi", "Wi-Fi de casa", "Wi-Fi de casa"));
    hint(box, t("To approve this Wi-Fi, use the command below on the computer. Use only a trusted network.",
      "Para autorizar este Wi-Fi, use o comando abaixo no computador. Use apenas uma rede de confian\u00e7a.",
      "Para aprobar esta red, usa el comando de abajo en la computadora. Usa solo una red de confianza."));
    add(box, "code", "spark serve https --wifi add");
    hint(box, t("With a matching .local name and NetworkManager. Clear the list and stay local with",
      "Requer nome .local v\u00e1lido e NetworkManager. Para limpar a lista e ficar s\u00f3 no computador, use",
      "Requiere un nombre .local v\u00e1lido y NetworkManager. Para borrar la lista y usar solo la computadora, usa"));
    add(box, "code", "spark serve https --wifi pause");
    var power = add(box, "div", "", "phone-card");
    var label = t("always on", "sempre ligado", "siempre encendida");
    var unknown = t("unknown", "sem confirma\u00e7\u00e3o", "sin confirmar");
    function yn(b) {
      return b === true ? t("yes", "sim", "s\u00ed") : b === false ? t("no", "n\u00e3o", "no") : unknown;
    }
    async function status() {
      var data = await owner("power");
      title(power, label);
      if (!data.supported) {
        hint(power, t("Unavailable here. Check power on the computer.", "Indispon\u00edvel aqui. Verifique a energia no computador.", "No disponible aqu\u00ed. Revisa la energ\u00eda en la computadora."));
        return;
      }
      hint(power, t("Requested", "Solicitado", "Solicitado") + " \u00b7 " + yn(data.requested));
      hint(power, t("User services before login", "Servi\u00e7os antes de entrar", "Servicios antes de iniciar sesi\u00f3n") + " \u00b7 " + yn(data.linger));
      function unit(name, state) {
        hint(power, name + " \u00b7 " + t("start enabled", "in\u00edcio ativado", "inicio activado") + " \u00b7 " + yn(state.enabled) +
          " / " + t("running", "em execu\u00e7\u00e3o", "en ejecuci\u00f3n") + " \u00b7 " + yn(state.running));
      }
      unit(t("Page", "P\u00e1gina", "P\u00e1gina"), data.forge);
      unit(t("Engine", "Motor", "Motor"), data.serve);
      hint(power, t("Sleep modes blocked", "Modos de suspens\u00e3o bloqueados", "Modos de suspensi\u00f3n bloqueados") + " \u00b7 " +
        (data.masked === null ? unknown : data.masked + "/4"));
      hint(power, t("Ignore lid setting", "Ajuste para ignorar a tampa", "Ajuste para ignorar la tapa") + " \u00b7 " + yn(data.lid));
      hint(power, t("Keep plugged in and ventilated. It may drain the battery. Shut down before putting it in a bag.",
        "Deixe na tomada e em local ventilado. A bateria pode acabar. Desligue antes de guardar na bolsa.",
        "D\u00e9jala enchufada y ventilada. La bater\u00eda puede agotarse. Ap\u00e1gala antes de guardarla en la bolsa."));
      var choice = data.requested ? "off" : "on";
      hint(power, data.requested ? t("Turning off leaves shared startup settings and other policies in place.",
        "Desativar preserva o in\u00edcio compartilhado e as outras configura\u00e7\u00f5es.",
        "Desactivar conserva el inicio compartido y los dem\u00e1s ajustes.") :
        t("Starts before login and keeps the computer awake even with the lid closed.",
          "Inicia antes de entrar e mant\u00e9m o computador acordado mesmo com a tampa fechada.",
          "Inicia antes de entrar y mantiene la computadora despierta incluso con la tapa cerrada."));
      var change = data.requested ? t("Turn off", "Desativar", "Desactivar") : t("Turn on", "Ativar", "Activar");
      button(power, change, async function () {
        var request = await owner("power-request", {choice:choice});
        title(power, change + " \u00b7 " + t("pending", "pendente", "pendiente"));
        hint(power, t("Confirm on the computer within five minutes. Then check the result here.",
          "Confirme no computador em at\u00e9 cinco minutos. Depois confira o resultado aqui.",
          "Confirma en la computadora en cinco minutos. Despu\u00e9s revisa el resultado aqu\u00ed."));
        add(power, "code", "spark serve boot --confirm");
        button(power, t("Check result", "Conferir resultado", "Ver resultado"), status);
        button(power, t("Cancel", "Cancelar", "Cancelar"), async function () {
          await owner("power-cancel", {id:request.id});
          await status();
        }, true);
      });
      button(power, t("Refresh", "Atualizar", "Actualizar"), status, true);
    }
    button(power, label, status, true);
  }
  async function load() {
    clearTimeout(tick);
    controls();
    settings.hidden = !secure;
    if (!secure) return;
    title(settings, t("phones", "celulares", "tel\u00e9fonos"));
    try {
      if (me.role === "admin") return await management();
      var scope = (await post("phone", "scope")).scope;
      hint(settings, statusText(scope));
      if (!available(scope)) return;
      /* the computer's own login: the server refuses to save it */
      if (me.computer) {
        hint(settings, t("This login cannot be saved on a phone. For one that can, run this on the computer with a new name:",
          "Este acesso n\u00e3o pode ser salvo no celular. Para criar um que possa, rode isto no computador com um nome novo:",
          "Este acceso no se puede guardar en el tel\u00e9fono. Para crear uno que s\u00ed, ejecuta esto en la computadora con un nombre nuevo:"));
        add(settings, "code", "sk user invite " + t("NAME", "NOME", "NOMBRE"));
        return;
      }
      if (!me.phone) button(settings, t("Remember this phone", "Lembrar este celular", "Recordar este tel\u00e9fono"), function () { consent(me.user); });
      if (me.scanned) hint(settings, t("This phone came in with your card. Keep the card: it still works.",
        "Este celular entrou com o seu cart\u00e3o. Guarde o cart\u00e3o: ele continua valendo.",
        "Este tel\u00e9fono entr\u00f3 con tu tarjeta. Guarda la tarjeta: sigue funcionando."));
      else button(settings, t("Save recovery card", "Guardar cart\u00e3o de recupera\u00e7\u00e3o", "Guardar tarjeta de recuperaci\u00f3n"), function () { return recovery(settings); }, true);
      var pending = add(settings, "div");
      async function poll() {
        if ($("view-config").hidden || !pending.isConnected) return;
        var req;
        try { req = await post("my-phone", "status"); }
        catch (_) { return; }
        if (!req.digits) {
          tick = setTimeout(poll, 2500);
          return;
        }
        add(pending, "p", req.digits, "digits");
        hint(pending, t("Compare these numbers on your new phone.", "Confira os n\u00fameros no novo celular.", "Compara los n\u00fameros en tu nuevo tel\u00e9fono."));
        button(pending, t("Allow my new phone", "Permitir meu novo celular", "Permitir mi nuevo tel\u00e9fono"), async function () {
          await post("my-phone", "approve", req);
          title(pending, t("finish on your new phone", "conclua no novo celular", "termina en tu nuevo tel\u00e9fono"));
        });
      }
      await poll();
    } catch (e) { problem(settings, e); }
  }
  async function lost(manual) {
    clearTimeout(tick);
    clearInterval(check);
    clear(settings);
    clear($("owner-power"));
    if (!secure || manual) return legacy();
    $("legacy").hidden = true;
    panel.hidden = false;
    var data, pending, scope;
    try { scope = (await post("phone", "scope")).scope; }
    catch (_) { return legacy(); }
    if (!available(scope)) return welcome(scope);
    try {
      pending = await saved("pending");
      data = pending || await saved();
    }
    catch (_) { return welcome(scope); }
    if (scanned && (!data || data.name !== scanned.name)) return consent(scanned.name);
    if (!data) return welcome(scope);
    try {
      await post("phone", "return", data);
      if (pending) await storage("promote");
      auth.gained();
    } catch (e) {
      if (e.message === "denied") {
        await storage("delete", null, pending ? "pending" : "current").catch(function () {});
        if (pending || scanned) return lost();
      }
      problem(panel, e);
    }
  }
  function signedIn() {
    clearInterval(check);
    scanned = null;
    clear(panel);
    panel.hidden = true;
    $("user-rotate").hidden = !!me.phone;
    if (me.phone) {
      $("hello-hi").textContent = t("hi, ", "oi, ", "hola, ") + me.user;
      check = setInterval(async function () {
        if (document.hidden || !auth.ok) return;
        try {
          var res = await fetch("/api/me", {cache:"no-store"});
          if (res.status === 401) auth.lost();
        } catch (_) { /* wait for the computer to return */ }
      }, 5000);
    }
    document.body.classList.toggle("phone", !!me.phone);
  }
  async function logout() {
    if (me.phone && !window.confirm(t("Forget this phone? Keep another login or recovery card to reopen your chats.",
      "Esquecer este celular? Guarde outro acesso ou o cart\u00e3o para reabrir suas conversas.",
      "\u00bfOlvidar este tel\u00e9fono? Guarda otro acceso o la tarjeta para volver a abrir tus chats."))) return;
    try {
      function end() {
        return fetch("/api/logout", {method:"POST", headers:{"Content-Type":"application/json", "X-Spark":"1"}, body:"{}"});
      }
      var res = await end();
      if (res.status === 401 && me.phone) {
        var login = await saved("pending") || await saved();
        if (login && login.name === me.user) {
          try {
            await post("phone", "return", login);
            res = await end();
            if (!res.ok) throw Error();
          } catch (e) { if (e.message !== "denied") throw e; }
        }
      }
      if (!res.ok && res.status !== 401) throw Error();
      if (secure) {
        await storage("delete").catch(function () {});
        await storage("delete", null, "pending").catch(function () {});
      }
      location.replace("/");
    } catch (_) {
      $("logout-error").textContent = t("Could not sign out. Try again.", "N\u00e3o foi poss\u00edvel sair. Tente de novo.", "No se pudo salir. Int\u00e9ntalo de nuevo.");
    }
  }
  function retryMessage(kind) {
    if (kind === "loading") return t("The model is still loading. Try again in a moment.",
      "O modelo ainda est\u00e1 carregando. Tente de novo em instantes.",
      "El modelo sigue cargando. Vuelve a intentarlo en un momento.");
    if (kind === "timeout") return t("The reply took too long. Try again in a moment.",
      "A resposta demorou demais. Tente de novo em instantes.",
      "La respuesta tard\u00f3 demasiado. Vuelve a intentarlo en un momento.");
    return "";
  }
  function chatError() {
    return t("The computer could not answer. Ask the owner to check spark.",
      "O computador n\u00e3o respondeu. Pe\u00e7a a quem fez o convite para verificar o spark.",
      "La computadora no respondi\u00f3. Pide a quien te invit\u00f3 que revise spark.");
  }
  return {retryMessage:retryMessage, chatError:chatError, load:load, lost:lost, signedIn:signedIn, logout:logout, t:t};
};
