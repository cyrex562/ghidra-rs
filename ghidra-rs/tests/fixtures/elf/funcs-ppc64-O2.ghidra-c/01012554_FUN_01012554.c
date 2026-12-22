
long FUN_01012554(uint *param_1,undefined8 param_2,long param_3)

{
  bool bVar1;
  long *plVar2;
  long lVar3;
  ulong uVar4;
  ulong uVar5;
  ulong uVar6;
  int iVar7;
  ulong uVar8;
  long *plVar9;
  byte in_xer_so;
  byte in_cr0;
  long alStack_98 [4];
  ulong local_70 [3];
  
                    /* Unresolved local var: long r5@[???]
                       Unresolved local var: long r0@[???]
                       Unresolved local var: long r4@[???] */
  uVar8 = (*(long *)(param_1 + 10) - *(long *)(param_1 + 0xe)) + param_3;
  lVar3 = (long)(int)param_1[0x1e];
  syscall(0);
  if ((bool)(in_cr0 & 1)) {
    lVar3 = -lVar3;
  }
  uVar4 = FUN_010123d8(lVar3,alStack_98 + 4,2);
  if (uVar4 != uVar8) {
    iVar7 = 2;
    plVar9 = alStack_98 + 4;
    do {
      if ((long)uVar4 < 0) {
        *(undefined1 (*) [16])(param_1 + 8) = (undefined1  [16])0x0;
        param_1[0xe] = 0;
        param_1[0xf] = 0;
        *param_1 = *param_1 | 0x20;
        if (iVar7 == 2) {
          return 0;
        }
        return param_3 - plVar9[1];
      }
      uVar5 = plVar9[1];
      uVar8 = uVar8 - uVar4;
      bVar1 = uVar5 < uVar4;
      lVar3 = 0;
      if (bVar1) {
        lVar3 = 0x10;
      }
      uVar6 = 0;
      if (bVar1) {
        uVar6 = uVar5;
      }
      iVar7 = iVar7 - (uint)(uVar5 < uVar4);
      plVar2 = (long *)((long)plVar9 + lVar3);
      *plVar2 = *plVar2 + (uVar4 - uVar6);
      lVar3 = 8;
      if (bVar1) {
        lVar3 = 0x18;
      }
      *(ulong *)((long)plVar9 + lVar3) = *(long *)((long)plVar9 + lVar3) - (uVar4 - uVar6);
      lVar3 = (long)(int)param_1[0x1e];
      syscall(0);
      if ((bool)(in_xer_so & 1)) {
        lVar3 = -lVar3;
      }
      uVar4 = FUN_010123d8(lVar3,plVar2,(long)iVar7);
      plVar9 = plVar2;
    } while (uVar4 != uVar8);
  }
  lVar3 = *(long *)(param_1 + 0x16);
  *(long *)(param_1 + 0xe) = lVar3;
  *(long *)(param_1 + 10) = lVar3;
  *(long *)(param_1 + 8) = lVar3 + *(long *)(param_1 + 0x18);
  return param_3;
}

