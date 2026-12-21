# NEXUS SECURITY

Aplicativo Android de auditoria web ética e não destrutiva.

## Recursos atuais
- Cadastro de domínio HTTPS e confirmação de autorização escrita.
- Bloqueio de hosts locais/privados e portas personalizadas.
- Verificação de cabeçalhos HTTP de segurança.
- Verificação HEAD de caminhos frequentemente expostos (não baixa corpos).
- Relatório TXT exportável pelo seletor de arquivos Android.
- Build de APK debug via GitHub Actions.

## Limites de segurança
Este projeto não realiza exploração, força bruta, bypass de autenticação, leitura de conteúdo de arquivos, extração de credenciais, coleta de tokens ou exfiltração de dados. Um status HTTP 2xx em um caminho sensível é apenas um indício e precisa de validação manual autorizada. A pontuação é indicativa, não uma certificação.

Use somente em domínios sob sua administração ou cobertos por autorização escrita. O operador deve definir escopo e janela de teste.

## Compilar
O workflow `.github/workflows/android-apk.yml` compila com JDK 17, Gradle 8.9 e Android SDK. Abra Actions no GitHub e baixe o artefato `nexus-security-debug-apk` quando o workflow terminar com sucesso.
