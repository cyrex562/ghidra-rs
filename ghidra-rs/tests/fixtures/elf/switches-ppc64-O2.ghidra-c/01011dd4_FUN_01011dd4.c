
/* WARNING: Control flow encountered bad instruction data */

void FUN_01011dd4(long param_1,long param_2)

{
  long unaff_r2;
  long *plVar1;
  ulong uVar2;
  int iVar4;
  long lVar3;
  char *pcVar5;
  long lVar6;
  long lVar7;
  undefined1 *puVar8;
  long lVar9;
  byte in_xer_so;
  undefined1 auStack_172 [2];
  undefined1 local_170 [7];
  byte bStack_169;
  u8 auStack_158 [48];
  undefined8 local_128;
  long local_100;
  long local_f8;
  long local_f0;
  long local_e8;
  undefined8 local_d8;
  long local_a0;
  void *local_90;
  long local_60;
  long local_58;
  
  fastMemset(auStack_158,0,0x130);
  *(long *)(unaff_r2 + 0x8468) = param_1;
  plVar1 = (long *)(param_1 + -8);
  lVar9 = param_1 + 0x10;
  lVar3 = 0;
  do {
    lVar7 = lVar3;
    lVar6 = lVar9;
    plVar1 = plVar1 + 1;
    lVar9 = lVar6 + 8;
    lVar3 = lVar7 + 1;
  } while (*plVar1 != 0);
  *(long *)(unaff_r2 + 0x8490) = lVar6 + -8;
  uVar2 = *(ulong *)(lVar6 + -8);
  if (uVar2 == 0) {
    *(undefined8 *)(unaff_r2 + 0x84f0) = 0;
  }
  else {
    lVar9 = param_1 + lVar7 * 8;
    do {
      if (uVar2 < 0x26) {
        *(undefined8 *)(auStack_158 + uVar2 * 8) = *(undefined8 *)(lVar9 + 0x10);
      }
      uVar2 = *(ulong *)(lVar9 + 0x18);
      lVar9 = lVar9 + 0x10;
    } while (uVar2 != 0);
    *(undefined8 *)(unaff_r2 + 0x84f0) = local_d8;
    if (local_58 != 0) {
      *(long *)(unaff_r2 + 0x8470) = local_58;
    }
  }
  *(undefined8 *)(unaff_r2 + 0x84b8) = local_128;
  if (param_2 == 0) {
    param_2 = local_60;
  }
  if (param_2 == 0) {
    param_2 = unaff_r2 + -0x2da14;
  }
  *(long *)(unaff_r2 + 0x8480) = param_2;
  *(long *)(unaff_r2 + 0x8478) = param_2;
  pcVar5 = (char *)(param_2 + -1);
  do {
    while( true ) {
      param_2 = param_2 + 1;
      pcVar5 = pcVar5 + 1;
      if (*pcVar5 != '/') break;
      *(long *)(unaff_r2 + 0x8478) = param_2;
    }
  } while (*pcVar5 != '\0');
  FUN_010123f8(auStack_158);
  dummy1(local_90);
  if ((local_100 != local_f8) || (local_f0 != local_e8 || local_a0 != 0)) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r3@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r5@[???] */
    iVar4 = (int)local_170;
    syscall(0);
    if ((bool)(in_xer_so & 1)) {
      iVar4 = -iVar4;
    }
    if (iVar4 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
      halt_baddata();
    }
    lVar9 = 6;
    puVar8 = auStack_172;
    do {
      if ((puVar8[9] & 0x20) != 0) {
                    /* Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???]
                       Unresolved local var: long r3@[???] */
        syscall(0);
        lVar3 = unaff_r2 + -0x2da13;
        if ((bool)(in_xer_so & 1)) {
          lVar3 = -(unaff_r2 + -0x2da13);
        }
        if (lVar3 < 0) {
                    /* WARNING: Bad instruction - Truncating control flow here */
          halt_baddata();
        }
      }
      lVar9 = lVar9 + 8;
      puVar8 = puVar8 + 8;
    } while (lVar9 != 0x1e);
    *(undefined1 *)(unaff_r2 + 0x848a) = 1;
  }
  return;
}

