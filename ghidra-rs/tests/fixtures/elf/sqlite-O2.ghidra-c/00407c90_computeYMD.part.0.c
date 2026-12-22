
void computeYMD_part_0(undefined1 (*param_1) [16])

{
  ulong uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  
  if (param_1[2][8] == '\0') {
    *(undefined4 *)param_1[1] = 1;
    param_1[2][10] = 1;
    *(undefined8 *)(*param_1 + 8) = 0x1000007d0;
    return;
  }
  uVar1 = *(ulong *)*param_1;
  if (0x1a6401072fdff < uVar1) {
    param_1[2] = (undefined1  [16])0x0;
    *param_1 = (undefined1  [16])0x0;
    param_1[2][0xe] = 1;
    param_1[1] = (undefined1  [16])0x0;
    return;
  }
  param_1[2][10] = 1;
  iVar3 = (int)((uVar1 + 43200000) / 86400000);
  iVar2 = (int)(((double)iVar3 - 1867216.25) / 36524.25);
  iVar4 = iVar2 + 3;
  if (-1 < iVar2) {
    iVar4 = iVar2;
  }
  iVar3 = (iVar2 - (iVar4 >> 2)) + 0x5f5 + iVar3;
  uVar5 = (uint)(((double)iVar3 - 122.1) / 365.25);
  iVar3 = iVar3 - (uint)((ulong)(uVar5 & 0x7fff) * 0x2da8000027f3 >> 0x25);
  iVar2 = (int)((double)iVar3 / 30.6001);
  *(int *)param_1[1] = iVar3 - (int)((double)iVar2 * 30.6001);
  iVar4 = iVar2 + -0xd;
  if (iVar2 < 0xe) {
    iVar4 = iVar2 + -1;
  }
  *(int *)(*param_1 + 0xc) = iVar4;
  *(uint *)(*param_1 + 8) = (uVar5 - 0x126c) + (uint)(iVar4 < 3);
  return;
}

