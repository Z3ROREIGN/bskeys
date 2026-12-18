# BSKeys — License API

Backend genérico de licenças para aplicativos que você administra. Não altera APKs nem substitui sistemas de licença de terceiros.

## Recursos
- Planos de 1 dia (`1d`), 7 dias (`7d`), 30 dias (`30d`) e vitalício (`lifetime`).
- Geração de chaves aleatórias; somente o hash SHA-256 fica armazenado.
- Validação e ativação vinculada ao primeiro identificador de dispositivo.
- Consulta administrativa e revogação de chaves.
- Cloudflare Workers + D1.

## Implantação

1. Instale Node.js e Wrangler: `npm install -g wrangler`.
2. Autentique: `wrangler login`.
3. Crie o banco: `wrangler d1 create bskeys-db`.
4. Copie o `database_id` retornado para `wrangler.toml`.
5. Inicialize o schema: `wrangler d1 execute bskeys-db --file=./schema.sql`.
6. Defina um segredo forte: `wrangler secret put ADMIN_TOKEN`.
7. Publique: `wrangler deploy`.

Antes de produção, substitua `ALLOWED_ORIGIN = "*"` pelo domínio do seu app/painel. Não exponha o token administrativo no aplicativo cliente.

## API

### Verificar licença
`POST /api/check`
```json
{ "key": "BSK-ABCDEF-123456-ABCDEF-123456-ABCDEF-123456", "deviceId": "install-id-gerado-pelo-app" }
```
Respostas: `valid: true`; ou `KEY_NOT_FOUND`, `REVOKED`, `EXPIRED`, `DEVICE_LIMIT`.

### Criar chave
`POST /api/admin/keys` com `Authorization: Bearer SEU_ADMIN_TOKEN`
```json
{ "plan": "30d", "note": "cliente opcional" }
```
Use `1d`, `7d`, `30d` ou `lifetime`. A chave aparece apenas na resposta de criação; guarde-a com segurança.

### Listar licenças
`GET /api/admin/keys` com o mesmo cabeçalho de autorização. Retorna metadados, nunca as chaves em texto puro.

### Revogar
`DELETE /api/admin/keys/ID_DA_LICENCA` com o mesmo cabeçalho.

### Saúde
`GET /api/health`

## Observações de segurança
- O identificador de dispositivo enviado pelo cliente pode ser falsificado por um cliente modificado; vínculo por ID é uma barreira básica, não atestado de hardware.
- Para produção, adicione limites de requisição, logs/auditoria, política de backup e autenticação administrativa com rotação de segredo.
- Não coloque `ADMIN_TOKEN` no APK. O endpoint administrativo deve ser chamado somente por servidor/painel confiável.
- O cliente deve falhar de forma segura quando não conseguir validar, conforme a política do seu próprio aplicativo.
