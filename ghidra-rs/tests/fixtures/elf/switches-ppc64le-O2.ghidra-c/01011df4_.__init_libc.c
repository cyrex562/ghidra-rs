
/* WARNING: Control flow encountered bad instruction data */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void ___init_libc(char **envp,char *pn)

{
  char **ppcVar1;
  int iVar2;
  char **ppcVar3;
  char *pcVar4;
  undefined1 *puVar5;
  char *pcVar6;
  char **ppcVar7;
  long lVar8;
  byte *pbVar9;
  long lVar10;
  byte in_xer_so;
  byte abStack_172 [2];
  undefined1 local_170 [6];
  byte abStack_16a [2];
  undefined **ppuStack_168;
  undefined8 local_160;
  size_t asStack_158 [6];
  undefined8 local_128;
  long local_100;
  long local_f8;
  long local_f0;
  long local_e8;
  undefined8 local_d8;
  long local_a0;
  void *local_90;
  char *local_60;
  long local_58;
  
                    /* local function entry for global function __init_libc at {@address 01011dec}
                        */
  fastMemset((____u8)asStack_158,0,0x130);
  ppuStack_168 = &TOC_BASE;
  ppcVar3 = envp + -1;
  ppcVar1 = envp + 2;
  lVar10 = 0;
  do {
    lVar8 = lVar10;
    ppcVar7 = ppcVar1;
    ppcVar3 = ppcVar3 + 1;
    ppcVar1 = ppcVar7 + 1;
    lVar10 = lVar8 + 1;
  } while (*ppcVar3 != (char *)0x0);
  _DAT_0102e000 = ppcVar7 + -1;
  pcVar4 = ppcVar7[-1];
  if (pcVar4 == (char *)0x0) {
    _DAT_0102e060 = 0;
  }
  else {
    ppcVar3 = envp + lVar8;
    do {
      if (pcVar4 < (char *)0x26) {
        asStack_158[(long)pcVar4] = (size_t)ppcVar3[2];
      }
      pcVar4 = ppcVar3[3];
      ppcVar3 = ppcVar3 + 2;
    } while (pcVar4 != (char *)0x0);
    _DAT_0102e060 = local_d8;
    if (local_58 != 0) {
      _DAT_0102dfe0 = local_58;
    }
  }
  _DAT_0102e028 = local_128;
  if (pn == (char *)0x0) {
    pn = local_60;
  }
  if (pn == (char *)0x0) {
    pn = &DAT_00ff82c4;
  }
  pcVar4 = pn + -1;
  pcVar6 = pn;
  _DAT_0102dfe8 = pn;
  do {
    while( true ) {
      pcVar6 = pcVar6 + 1;
      pcVar4 = pcVar4 + 1;
      if (*pcVar4 != '/') break;
      _DAT_0102dfe8 = pcVar6;
    }
  } while (*pcVar4 != '\0');
  _DAT_0102dfd8 = envp;
  _DAT_0102dff0 = pn;
  ___init_tls(asStack_158);
  ppuStack_168 = &TOC_BASE;
  dummy1(local_90);
  if ((local_100 != local_f8) || (local_f0 != local_e8 || local_a0 != 0)) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???] */
    iVar2 = (int)local_170;
    local_160 = 2;
    ppuStack_168 = (undefined **)_DAT_00ff82d8;
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      iVar2 = -iVar2;
    }
    if (iVar2 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    }
    lVar10 = 6;
    pbVar9 = abStack_172;
    do {
      pbVar9 = pbVar9 + 8;
      if ((*pbVar9 & 0x20) != 0) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r3@[???] */
        puVar5 = &DAT_00ff82c5;
        syscall(0);
        if ((bool)(in_xer_so & 1)) {
          puVar5 = (undefined1 *)0xffffffffff007d3b;
        }
        if ((long)puVar5 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
          halt_baddata();
        }
      }
      lVar10 = lVar10 + 8;
    } while (lVar10 != 0x1e);
    DAT_0102dffa = 1;
  }
  return;
}

