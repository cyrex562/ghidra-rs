
/* WARNING: Control flow encountered bad instruction data */

void __init_libc(char **envp,char *pn)

{
  char **ppcVar1;
  char **ppcVar2;
  char *pcVar3;
  int iVar5;
  long lVar4;
  char **ppcVar6;
  long in_r12;
  undefined1 *puVar7;
  long lVar8;
  byte in_xer_so;
  undefined1 auStack_172 [2];
  undefined1 auStack_170 [7];
  byte bStack_169;
  long lStack_168;
  undefined8 uStack_160;
  u8 auStack_158 [48];
  undefined8 uStack_128;
  long lStack_100;
  long lStack_f8;
  long lStack_f0;
  long lStack_e8;
  undefined8 uStack_d8;
  long lStack_a0;
  void *pvStack_90;
  char *pcStack_60;
  long lStack_58;
  
                    /* Unresolved local var: size_t[38] aux@[???]
                       Unresolved local var: pollfd[3] pfd@[???]
                       Unresolved local var: size_t i@[???]
                       Unresolved local var: size_t * auxv@[???]
                       Unresolved local var: int r@[???] */
  fastMemset(auStack_158,0,0x130);
  *(char ***)(in_r12 + 0x2428c) = envp;
  ppcVar2 = envp + -1;
  ppcVar1 = envp + 2;
  lVar8 = 0;
  do {
    lVar4 = lVar8;
    ppcVar6 = ppcVar1;
    ppcVar2 = ppcVar2 + 1;
    ppcVar1 = ppcVar6 + 1;
    lVar8 = lVar4 + 1;
  } while (*ppcVar2 != (char *)0x0);
  *(char ***)(in_r12 + 0x242b4) = ppcVar6 + -1;
  pcVar3 = ppcVar6[-1];
  if (pcVar3 == (char *)0x0) {
    *(undefined8 *)(in_r12 + 0x24314) = 0;
  }
  else {
    ppcVar2 = envp + lVar4;
    do {
      if (pcVar3 < (char *)0x26) {
        *(char **)(auStack_158 + (long)pcVar3 * 8) = ppcVar2[2];
      }
      pcVar3 = ppcVar2[3];
      ppcVar2 = ppcVar2 + 2;
    } while (pcVar3 != (char *)0x0);
    *(undefined8 *)(in_r12 + 0x24314) = uStack_d8;
    if (lStack_58 != 0) {
      *(long *)(in_r12 + 0x24294) = lStack_58;
    }
  }
  *(undefined8 *)(in_r12 + 0x242dc) = uStack_128;
  if (pn == (char *)0x0) {
    pn = pcStack_60;
  }
  if (pn == (char *)0x0) {
    pn = (char *)(in_r12 + -0x11764);
  }
  *(char **)(in_r12 + 0x242a4) = pn;
  *(undefined8 *)(in_r12 + 0x2429c) = pn;
  pcVar3 = pn + -1;
  do {
    while( true ) {
      pn = pn + 1;
      pcVar3 = pcVar3 + 1;
      if (*pcVar3 != '/') break;
      *(undefined8 *)(in_r12 + 0x2429c) = pn;
    }
  } while (*pcVar3 != '\0');
  lStack_168 = in_r12 + 0x1bf04;
  FUN_01011fd8(auStack_158);
  lStack_168 = in_r12 + 0x1bf04;
  dummy1(pvStack_90);
  if ((lStack_100 != lStack_f8) || (lStack_f0 != lStack_e8 || lStack_a0 != 0)) {
    iVar5 = (int)auStack_170;
    uStack_160 = 0x200000000;
    lStack_168 = *(undefined8 *)(in_r12 + -0x11750);
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      iVar5 = -iVar5;
    }
    if (iVar5 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    }
    lVar8 = 6;
    puVar7 = auStack_172;
    do {
      if ((puVar7[9] & 0x20) != 0) {
        syscall(0);
        lVar4 = in_r12 + -0x11763;
        if ((bool)(in_xer_so & 1)) {
          lVar4 = -(in_r12 + -0x11763);
        }
        if (lVar4 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
          halt_baddata();
        }
      }
      lVar8 = lVar8 + 8;
      puVar7 = puVar7 + 8;
    } while (lVar8 != 0x1e);
    *(undefined1 *)(in_r12 + 0x242ae) = 1;
  }
  return;
}

