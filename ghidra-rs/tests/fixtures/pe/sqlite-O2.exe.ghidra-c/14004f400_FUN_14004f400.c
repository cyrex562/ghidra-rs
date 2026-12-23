
void FUN_14004f400(longlong param_1)

{
  ushort uVar1;
  short *psVar2;
  short sVar3;
  ushort uVar4;
  ushort uVar5;
  short sVar6;
  ulonglong uVar7;
  
  psVar2 = *(short **)(param_1 + 0x10);
  uVar1 = *(ushort *)(param_1 + 0x5e);
  uVar4 = 5;
  if (uVar1 < 5) {
    uVar4 = uVar1;
  }
  sVar3 = *(short *)(*(longlong *)(param_1 + 0x18) + 0x3a);
  if (sVar3 < 99) {
    *(undefined2 *)(*(longlong *)(param_1 + 0x18) + 0x3a) = 99;
    sVar3 = 99;
  }
  sVar6 = sVar3 + -10;
  if (*(longlong *)(param_1 + 0x48) == 0) {
    sVar6 = sVar3;
  }
  *psVar2 = sVar6;
  FUN_1400d2d90((undefined8 *)(psVar2 + 1),(undefined8 *)&DAT_1400ff896,
                (ulonglong)(ushort)(uVar4 * 2));
  uVar5 = *(ushort *)(param_1 + 0x5e);
  if (uVar4 < uVar5) {
    uVar4 = 5;
    if (uVar1 < 5) {
      uVar4 = uVar1;
    }
    uVar7 = (ulonglong)uVar4;
    do {
      psVar2[uVar7 + 1] = 0x17;
      uVar7 = uVar7 + 1;
      uVar5 = *(ushort *)(param_1 + 0x5e);
    } while (uVar7 < uVar5);
  }
  if (*(char *)(param_1 + 0x62) != '\0') {
    psVar2[uVar5] = 0;
  }
  return;
}

