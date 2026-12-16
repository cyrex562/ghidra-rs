
void __init_libc(char **envp,char *pn)

{
  char **ppcVar1;
  char **ppcVar2;
  char *pcVar3;
  ____u8 dest;
  char *pcVar4;
  char **ppcVar5;
  undefined1 *puVar6;
  int iVar7;
  int iVar8;
  byte in_xer_so;
  byte bVar9;
  undefined1 auStack_ca [2];
  u8 auStack_c8 [7];
  byte local_c1 [17];
  size_t asStack_b0 [6];
  size_t local_98;
  int local_84;
  int local_80;
  int local_7c;
  int local_78;
  size_t local_70;
  int local_54;
  void *local_4c;
  char *local_34;
  size_t local_30;
  
                    /* Unresolved local var: size_t[38] aux@[???]
                       Unresolved local var: pollfd[3] pfd@[???]
                       Unresolved local var: size_t i@[???]
                       Unresolved local var: size_t * auxv@[???]
                       Unresolved local var: int r@[???] */
  fastMemset((____u8)asStack_b0,0,0x98);
  ppcVar2 = envp + -1;
  iVar8 = 0;
  ppcVar1 = envp + 2;
  do {
    ppcVar5 = ppcVar1;
    iVar7 = iVar8;
    ppcVar2 = ppcVar2 + 1;
    iVar8 = iVar7 + 1;
    ppcVar1 = ppcVar5 + 1;
  } while (*ppcVar2 != (char *)0x0);
  __libc.auxv = (size_t *)(ppcVar5 + -1);
  pcVar3 = ppcVar5[-1];
  if (pcVar3 == (char *)0x0) {
    __hwcap = 0;
  }
  else {
    ppcVar2 = envp + iVar7;
    do {
      if (pcVar3 < (char *)0x26) {
        asStack_b0[(int)pcVar3] = (size_t)ppcVar2[2];
      }
      pcVar3 = ppcVar2[3];
      ppcVar2 = ppcVar2 + 2;
    } while (pcVar3 != (char *)0x0);
    __hwcap = local_70;
    if (local_30 != 0) {
      __sysinfo = local_30;
    }
  }
  __libc.page_size = local_98;
  if (pn == (char *)0x0) {
    pn = local_34;
  }
  if (pn == (char *)0x0) {
    pn = "";
  }
  pcVar3 = pn + -1;
  pcVar4 = pn;
  __progname = pn;
  do {
    while( true ) {
      pcVar4 = pcVar4 + 1;
      pcVar3 = pcVar3 + 1;
      if (*pcVar3 != '/') break;
      __progname = pcVar4;
    }
  } while (*pcVar3 != '\0');
  __environ = envp;
  __progname_full = pn;
  static_init_tls(asStack_b0);
  __init_ssp(local_4c);
  if (((local_84 != local_80) || (local_7c != local_78)) || (local_54 != 0)) {
    bVar9 = in_xer_so & 1;
    dest = auStack_c8;
    memcpyFast(dest,&DAT_0001042c,0x18);
                    /* Unresolved local var: long r3@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???] */
    syscall(0);
    if ((bool)(bVar9 & 1)) {
      dest = (____u8)-(int)dest;
    }
    iVar8 = 3;
    if ((int)dest < 0) {
      uRam00000000 = 0;
    }
    puVar6 = auStack_ca;
    do {
      if ((puVar6[9] & 0x20) != 0) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r3@[???] */
        pcVar3 = "/dev/null";
        syscall(0);
        if ((bool)(in_xer_so & 1)) {
          pcVar3 = (char *)0xfffefbdf;
        }
        if ((int)pcVar3 < 0) {
          uRam00000000 = 0;
        }
      }
      iVar8 = iVar8 + -1;
      puVar6 = puVar6 + 8;
    } while (iVar8 != 0);
    __libc.secure = '\x01';
  }
  return;
}

