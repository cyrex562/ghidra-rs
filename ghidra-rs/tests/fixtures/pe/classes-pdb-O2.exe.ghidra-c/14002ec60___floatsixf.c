
undefined1 __cdecl __floatsixf(float10 *param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  byte bVar3;
  ushort uVar4;
  
  if (param_2 == 0) {
    *(undefined8 *)param_1 = 0;
    *(undefined2 *)((longlong)param_1 + 8) = 0;
    return (char)param_1;
  }
  uVar2 = -param_2;
  if (-param_2 < 0) {
    uVar2 = param_2;
  }
  iVar1 = 0x1f;
  if (uVar2 != 0) {
    for (; uVar2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
    }
  }
  bVar3 = (byte)iVar1 ^ 0x1f;
  uVar4 = 0x8000;
  if (-1 < param_2) {
    uVar4 = 0;
  }
  *(ulonglong *)param_1 = (ulonglong)uVar2 << (bVar3 & 0x3f | 0x20) | 0x8000000000000000;
  *(ushort *)((longlong)param_1 + 8) =
       uVar4 | (short)((uVar2 >> 1) >> (~(bVar3 | 0x20) & 0x3f)) + (short)iVar1 + 0x3fffU;
  return (char)param_1;
}

