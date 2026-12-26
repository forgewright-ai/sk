"""Public certificate instructions. No script, credentials, cookies or account
information. The computer must independently vouch for the certificate."""
import html
import os
from urllib.parse import parse_qs, urlsplit

COPY = {
    "en": (
        "Connect to the computer",
        "Use the same Wi-Fi. Keep the invitation open on the computer.",
        "Get the certificate",
        "A root certificate changes what your phone trusts. Before installing, compare the entire SHA-256 fingerprint in the file details with the computer. If you cannot check it, get the file directly from the owner or stop.",
        "In Settings, search for Encryption and credentials. Choose Install a certificate, then CA certificate. Read the warning and choose the verified file.",
        "Open the verified profile in Safari. In Settings, open Profile Downloaded and install it within eight minutes. In General, About, Certificate Trust Settings, enable full trust only for this root.",
        "Return to this tab. Check the address against the computer. Stop at any security warning.",
        "Open secure page", "Choose your phone"),
    "pt-BR": (
        "Conecte ao computador",
        "Use o mesmo Wi-Fi. Deixe o convite aberto no computador.",
        "Obter o certificado",
        "Um certificado raiz muda o que o celular aceita como seguro. Antes de instalar, compare toda a identifica\xe7\xe3o SHA-256 nos detalhes do arquivo com a tela do computador. Se n\xe3o puder conferir, pe\xe7a o arquivo diretamente a quem fez o convite ou pare.",
        "Em Configura\xe7\xf5es, procure Criptografia e credenciais. Toque em Instalar um certificado e em Certificado de CA. Leia o aviso e escolha o arquivo verificado.",
        "Abra o perfil verificado no Safari. Em Ajustes, toque em Perfil Baixado e instale em at\xe9 oito minutos. Em Geral, Sobre, Certificados Confi\xe1veis, ative a confian\xe7a total s\xf3 para essa raiz.",
        "Volte a esta aba. Confira o endere\xe7o com o computador. Pare se aparecer um aviso de seguran\xe7a.",
        "Abrir p\xe1gina segura", "Escolha o celular"),
    "es": (
        "Conecta con la computadora",
        "Usa la misma red Wi-Fi. Deja la invitaci\xf3n abierta en la computadora.",
        "Obtener el certificado",
        "Un certificado ra\xedz cambia lo que acepta el tel\xe9fono. Antes de instalarlo, compara toda la huella SHA-256 en los detalles del archivo con la pantalla de la computadora. Si no puedes comprobarla, pide el archivo directamente o detente.",
        "En Ajustes, busca Cifrado y credenciales. Elige Instalar un certificado y Certificado de CA. Lee el aviso y elige el archivo verificado.",
        "Abre el perfil verificado en Safari. En Ajustes, toca Perfil descargado e inst\xe1lalo en ocho minutos. En General, Informaci\xf3n, Ajustes de confianza de los certificados, activa la confianza total solo para esta ra\xedz.",
        "Vuelve a esta pesta\xf1a. Compara la direcci\xf3n con la computadora. Detente si ves una advertencia de seguridad.",
        "Abrir p\xe1gina segura", "Elige tu tel\xe9fono"),
}


def terminal(en, pt, es):
    locale = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG", "")
    return {"pt": pt, "es": es}.get(locale[:2].lower(), en)


def guide(page, path, language, agent):
    query = parse_qs(urlsplit(path).query)
    preferred = language.lower().split(",")[0].split("-")[0].split(";")[0]
    lang = query.get("lang", [{"pt": "pt-BR", "es": "es"}.get(preferred, "en")])[0]
    if lang not in COPY:
        lang = "en"
    title, intro, download, warning, android, iphone, back, go, choose = COPY[lang]
    ios = query.get("os", ["ios" if "iphone" in agent.lower() else "android"])[0] == "ios"
    options = " ".join('<a href="?lang=%s">%s</a>' % (key, key) for key in COPY)
    url = html.escape(page + "/login#phone", quote=True)
    return (f'<!doctype html><html lang="{lang}"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>spark</title><style>body{margin:1em auto;padding:0 1em;max-width:28em;'
            'background:#161a25;color:#ece6da;font:1.2rem/1.45 system-ui;overflow-wrap:anywhere}'
            'h1{font-size:1.4em}a,b{color:#ffcd45}a{display:inline-block;padding:.55em}'
            'article{border-radius:14px;background:#1d2230;padding:1em}'
            '.go{background:#ffcd45;color:#161a25;font-weight:bold;border-radius:8px}</style>'
            f'<header><b translate="no">spark&gt;</b> {options}</header>'
            f'<h1>{title}</h1><p>{intro}</p><article>{warning}<p><a href="/ca">{download}</a></p>'
            f'{choose}<br><a href="?lang={lang}&amp;os=android">Android</a>'
            f'<a href="?lang={lang}&amp;os=ios">iPhone</a>'
            f'<h2>{"iPhone" if ios else "Android"}</h2>{iphone if ios else android}'
            f'<p>{back}</p><p>{url}</p><a class="go" href="{url}">{go}</a></article></html>').encode()
