
undefined8 FUN_140044770(longlong *param_1)

{
  longlong lVar1;
  undefined1 auVar2 [16];
  uint uVar3;
  undefined8 *puVar4;
  
  lVar1 = param_1[5];
  if (((*(byte *)((longlong)param_1 + 9) & 0x24) != 0) || ((int)param_1[4] != 0)) {
    FUN_140032b50(param_1);
  }
  puVar4 = FUN_14001cfd0(lVar1,0x38);
  if (puVar4 == (undefined8 *)0x0) {
    return 7;
  }
  if ((lVar1 != 0) && (puVar4 < *(undefined8 **)(lVar1 + 0x1f0))) {
    uVar3 = 0x80;
    if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar4) goto LAB_1400447df;
    if (*(undefined8 **)(lVar1 + 0x1e8) <= puVar4) {
      uVar3 = (uint)*(ushort *)(lVar1 + 0x1a6);
      goto LAB_1400447df;
    }
  }
  uVar3 = (*DAT_14011ca60)(puVar4);
LAB_1400447df:
  *puVar4 = 0;
  puVar4[1] = lVar1;
  puVar4[5] = 0;
  puVar4[2] = 0;
  puVar4[3] = 0;
  puVar4[4] = puVar4 + 7;
  auVar2._8_8_ = 0;
  auVar2._0_8_ = (longlong)(int)uVar3 - 0x38;
  *(short *)(puVar4 + 6) = (short)(SUB164(auVar2 * ZEXT816(0xaaaaaaaaaaaaaaab),8) >> 4);
  *(undefined2 *)((longlong)puVar4 + 0x32) = 1;
  *(undefined4 *)((longlong)puVar4 + 0x34) = 0;
  param_1[2] = (longlong)puVar4;
  *(undefined2 *)(param_1 + 1) = 0x410;
  param_1[6] = (longlong)FUN_140051b70;
  return 0;
}

