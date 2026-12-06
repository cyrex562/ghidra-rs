
void FUN_140023780(ulonglong *param_1,uint param_2)

{
  int iVar1;
  uint uVar2;
  byte bVar3;
  ushort uVar4;
  
  if (param_2 == 0) {
    *param_1 = 0;
    *(undefined2 *)(param_1 + 1) = 0;
    return;
  }
  uVar2 = -param_2;
  if ((int)-param_2 < 0) {
    uVar2 = param_2;
  }
  iVar1 = 0x1f;
  if (uVar2 != 0) {
    for (; uVar2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
    }
  }
  bVar3 = (byte)iVar1 ^ 0x1f;
  uVar4 = 0x8000;
  if (-1 < (int)param_2) {
    uVar4 = 0;
  }
  *param_1 = (ulonglong)uVar2 << (bVar3 & 0x3f | 0x20) | 0x8000000000000000;
  *(ushort *)(param_1 + 1) =
       uVar4 | (short)((uVar2 >> 1) >> (~(bVar3 | 0x20) & 0x3f)) + (short)iVar1 + 0x3fffU;
  return;
}

