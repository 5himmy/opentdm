### OpenTDM Makefile ###

-include .config

ifndef CPU
    CPU := $(shell uname -m | sed -e s/i.86/i386/ -e s/amd64/x86_64/ -e s/sun4u/sparc64/ -e s/arm.*/arm/ -e s/sa110/arm/ -e s/alpha/axp/)
endif

ifndef REV
    REV := $(shell git rev-list HEAD 2>/dev/null | wc -l | tr -d " ")
endif

ifndef VER
    # the last commit that changed the mod, "+" when there are changes on top
    COMMIT := $(shell git log -1 --format=%h -- . 2>/dev/null)
    ifneq ($(COMMIT),)
        COMMIT := $(COMMIT)$(shell git status --porcelain -- . 2>/dev/null | grep -q . && echo +)
    else
        # no git here: "git archive" filled in its commit
        COMMIT := $(shell grep -E '^[0-9a-f]+$$' COMMIT || echo unknown)
    endif
    VER := megahealth-$(COMMIT)
endif

CC ?= gcc
WINDRES ?= windres
STRIP ?= strip
RM ?= rm -f

CFLAGS ?= -std=c99 -O2 -fno-strict-aliasing -g -Wall -Wno-attribute-warning -Wno-unused-but-set-variable -MMD $(INCLUDES)
LDFLAGS ?= -shared
LIBS ?=

ifdef CONFIG_WINDOWS
    CC = i686-w64-mingw32-gcc
    WINDRES = i686-w64-mingw32-windres
    CFLAGS += -Duint8_t="unsigned char" \
              -Duint16_t="unsigned short int" \
              -Duint32_t="int" \
              -Duint64_t="unsigned long long" \
              -Din_addr_t="uint32_t"
    LDFLAGS += -mconsole
    LDFLAGS += -Wl,--nxcompat,--dynamicbase
    CURL_CFLAGS = -static -static-libgcc -DCURL_STATIC
    CFLAGS += -DHAVE_CURL $(CURL_CFLAGS) -DCURL_STATICLIB \
              -Ideps/win32/include
    LIBS += deps/win32/lib/libcurl.a \
            deps/win32/lib/libcrypto.a \
            deps/win32/lib/libcrypt32.a \
            deps/win32/lib/libz.a \
            deps/win32/lib/libssl.a \
            deps/win32/lib/libssh2.a \
            deps/win32/lib/libidn.a \
            deps/win32/lib/libiconv.a \
            deps/win32/lib/libintl.a \
            deps/win32/lib/libwldap32.a \
            deps/win32/lib/libgdi32.a \
            deps/win32/lib/libcrypto.a \
            deps/win32/lib/libcrypt32.a \
            deps/win32/lib/libssp.a \
            deps/win32/lib/libidn2.a \
            deps/win32/lib/libpthread.a \
            -static -static-libgcc
else
    CFLAGS += -fPIC -fvisibility=hidden
ifeq ($(wildcard deps/$(CPU)/curl/lib/libcurl.a),)
    # no bundled static libs for this CPU (e.g. aarch64 / Raspberry Pi):
    # link the system libcurl instead (apt install libcurl4-openssl-dev)
    CFLAGS += -DHAVE_CURL $(shell pkg-config --cflags libcurl)
    LIBS += $(shell pkg-config --libs libcurl)
else
    CURL_CFLAGS ?= -Ideps/$(CPU)/curl/include
    CFLAGS += -DHAVE_CURL $(CURL_CFLAGS) -DCURL_STATICLIB \
              -Ideps/$(CPU)/openssl/include \
              -Ideps/$(CPU)/zlib/include
    LIBS +=   deps/$(CPU)/curl/lib/libcurl.a \
              deps/$(CPU)/openssl/lib/libssl.a \
              deps/$(CPU)/openssl/lib/libcrypto.a \
              deps/$(CPU)/zlib/lib/libz.a
endif
endif

CFLAGS += -DC_ONLY
CFLAGS += -DOPENTDM_VERSION='"$(VER)"' -DOPENTDM_REVISION=$(REV)
RCFLAGS += -DOPENTDM_VERSION='\"$(VER)\"' -DOPENTDM_REVISION=$(REV)


OBJS := g_chase.o g_cmds.o g_combat.o g_func.o g_items.o g_main.o g_misc.o g_net.o \
g_phys.o g_save.o g_spawn.o g_svcmds.o g_target.o g_tdm_client.o g_tdm_cmds.o \
g_tdm_core.o g_tdm_curl.o g_tdm_macros.o g_tdm_stats.o g_tdm_vote.o g_trigger.o \
g_utils.o g_weapon.o mt19937.o p_client.o p_hud.o p_menu.o p_view.o p_weapon.o \
g_tdm_votemenu.o q_shared.o g_mh.o g_mh_json.o g_mh_live.o

ifdef CONFIG_WINDOWS
    CPU := x86
    OBJS += sys_win32.o
    OBJS += opentdm.o
    LIBS += -lws2_32
    TARGET ?= game$(CPU)-opentdm-$(VER).dll
    
else
    OBJS += sys_linux.o
    LIBS += -lm
    TARGET ?= game$(CPU)-opentdm-$(VER).so
endif

ifdef CONFIG_32BIT
	CFLAGS += -m32
	LDFLAGS += -m32
	CPU = x86
	TARGET ?= game$(CPU)-opentdm-$(VER).so
endif

all: $(TARGET)

default: all

.PHONY: all default clean strip install

# Define V=1 to show command line.
ifdef V
    Q :=
    E := @true
else
    Q := @
    E := @echo
endif

-include $(OBJS:.o=.d)

# the files with the version in them: built again when only the version changed
g_tdm_core.o g_tdm_curl.o: .version
.version: FORCE
	@echo '$(VER) $(REV)' | cmp -s - $@ || echo '$(VER) $(REV)' > $@
.PHONY: FORCE
FORCE:

%.o: %.c
	$(E) [CC] $@
	$(Q)$(CC) -c $(CFLAGS) -o $@ $<

%.o: %.rc
	$(E) [RC] $@
	$(Q)$(WINDRES) $(RCFLAGS) -o $@ $<

$(TARGET): $(OBJS)
	$(E) [LD] $@
	$(Q)$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

clean:
	$(E) [CLEAN]
	$(Q)$(RM) *.o *.d .version $(TARGET)

# into the folder that has baseq2/ (Linux). A server.cfg that is there stays.
# q2pro calls aarch64 arm64.
install: $(TARGET)
	@test -d "$(Q2DIR)/baseq2" || { echo "usage: make install Q2DIR=<the folder that has baseq2/>"; exit 1; }
	$(E) [INSTALL] $(Q2DIR)/opentdm
	$(Q)mkdir -p "$(Q2DIR)/opentdm"
	$(Q)install -m 755 $(TARGET) "$(Q2DIR)/opentdm/game$(subst aarch64,arm64,$(CPU)).so"
	$(Q)test -e "$(Q2DIR)/opentdm/server.cfg" || install -m 600 server.cfg.example "$(Q2DIR)/opentdm/server.cfg"

strip: $(TARGET)
	$(E) [STRIP]
	$(Q)$(STRIP) $(TARGET)

