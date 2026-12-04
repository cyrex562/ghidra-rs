
void FUN_140021240(ulonglong *param_1,uint param_2)

{
  int iVar1;
  byte bVar2;
  
  if (param_2 == 0) {
    *param_1 = 0;
    *(undefined2 *)(param_1 + 1) = 0;
    return;
  }
  iVar1 = 0x1f;
  if (param_2 != 0) {
    for (; param_2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
    }
  }
  bVar2 = (byte)iVar1 ^ 0x1f;
  *param_1 = (ulonglong)param_2 << (bVar2 & 0x3f | 0x20) | 0x8000000000000000;
  *(short *)(param_1 + 1) =
       (short)((param_2 >> 1) >> (~(bVar2 | 0x20) & 0x3f)) + (short)iVar1 + 0x3fff;
  return;
}

