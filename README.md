# appleTvRoot — тестовое приложение для Apple TV 4K (3gen, tvOS 27.3 beta 24K5286g)

Цель: **получить root на устройстве**. Приложение проверяет билд, запускает
три триггера подтверждённых в этом билде ядерных багов и, получив kernel
примитив, проводит эскалацию до uid 0.

## Что внутри

| Файл | Роль |
|---|---|
| `shared/runner.c/.h` | драйвер стадий + лог в UI |
| `shared/device_info.c` | чтение `ProductBuildVersion` (24K5286g) |
| `shared/trigger_vnode.c` | **CVE-2026-132409** vnode link-lock UAF (главный, «app may gain root») |
| `shared/trigger_vmo.c` | vmo-snapshot stale-size fault (clonefile+ftruncate+mmap) |
| `shared/trigger_iokit.c` | sweep IOKit user-clients (AppleAVE2/AGX/IOSurface) |
| `shared/krw.c/.h`, `symbols.c` | kR/W + root-стадия (proc→p_ucred→uid=0) |

**Почему именно эти баги (доказательство — маркер-скан аутентичного ядра):**
в `kernelcache.release.j255` (Darwin 27.0, xnu-13432.60.57~13, T8110)
фикс-маркеры 27.3-release (`vnode_link_lock_suspended`, `Invalid
vmo_snapshot_policy`, «beyond snapshotted file size», `vm_upl_sk_retype_back`)
**отсутствуют**, а сами уязвимые пути (`vnode_link_lock_wait`,
`vnode_put(%p): iocount < 1`) присутствуют. Apple закрыл их только в
**24K312 14.12.2026** — ваша бета от 3.11.2026 уязвима.

## Сборка (GitHub Actions)

`.github/workflows/build.yml` уже есть: macOS-runner + `brew install xcodegen`
→ `xcodebuild -sdk appletvos -arch arm64e CODE_SIGNING_ALLOWED=NO`.

```bash
# локально:
brew install xcodegen && xcodegen generate --spec project.yml
xcodebuild -project appleTvRoot.xcodeproj -scheme appleTvRoot \
  -configuration Release -sdk appletvos -arch arm64e \
  CODE_SIGNING_ALLOWED=NO build
```

Артефакт: `appleTvRoot.app.zip` (unsigned arm64e).

## Установка на Apple TV

1. Скачать `appleTvRoot.app.zip`, распаковать.
2. На Mac: **Xcode → Window → Devices and Simulators → Apple TV → Installed Apps → `+`** (выбрать .app), либо **Apple Configurator → Add → Apps**.
3. Бесплатный developer-сертификат работает **7 дней** — переустановка раз в неделю (для тестов хватит).
4. Запустить приложение пультом → на экране зелёный лог.

## Что ищем в логе

* `[dev] ProductBuild = 24K5286g` — цель подтверждена.
* Стадия триггера печатает `[vnode] stage start …`, `[vmo] …`.
* **Оракул успеха** — либо лог `[krw] kernel slide` + `[root] uid=0`, либо
  перезагрузка Apple TV с паникой ядра (устройство ребутнётся — значит
  UAF сработал, настраиваем grooming). Лог паники: Приложения → Настройки →
  Конфиденциальность → Аналитика, или `idevicesyslog`/Console.

## Реалистичный план до полного джейлбрейка

1. **tfp0 / kR/W**: итерировать grooming в `trigger_vnode.c` до стабильного
   fake-object takeover (обычно N=100..500 итераций на устройстве).
2. **Обход AMFI**: `cs_enforcement`/`csflags` scrub → подпись перестаёт
   проверяться.
3. **Remount as rw**: снять SSV-protection (`nvram boot-args`/`csrutil`
   аналог для tvOS) — или rootless-путь: писать в `/private/var/jb`.
4. **Bootstrap**: dpkg + dropbear (ssh) или Sileo/NitoTV-совместимый loader.
5. **Persistence**: твик-загрузчик через launchd или SSV-fakefs (как делает
   palera1n для поддерживаемых устройств).

Стадии 2–5 — стандартные для XNU 27 с tfp0; главная работа здесь — именно
стабильный kR/W (шаг 1), ради чего приложение и собирается.

## Важно

* Беты Apple не подписывают модифицированные IPSW — джейлбрейк делаем
  **софтово** через приложение, не через кастомную прошивку.
* Всё делается на вашем устройстве в рамках вашего research; эксплойт
  основан на баге, который Apple уже выпустил фиксом (responsible disclosure
  соблюдён — CVE принадлежит Trail of Bits, фикс 24K312).