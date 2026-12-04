
void FUN_140027910(ulonglong *param_1,uint param_2)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  ulonglong uVar4;
  
  uVar3 = param_2 & 0x7fff;
  if ((uVar3 - 0x400 & 0xffff) < 0x7800) {
    uVar2 = (short)(uVar3 >> 10) + 0x3ff0;
    uVar4 = ((ulonglong)uVar3 | 0xfffffffffffffc00) << 0x35;
  }
  else if (uVar3 < 0x7c00) {
    uVar2 = (ushort)uVar3;
    if (uVar2 == 0) {
      uVar4 = 0;
      uVar2 = 0;
    }
    else {
      uVar1 = 0xf;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar2 = (uVar1 ^ 0xf) + 0x1b & 0x1f;
      uVar4 = (ulonglong)uVar3 << ((char)uVar2 + 0x35U & 0x3f) | 0x8000000000000000;
      uVar2 = 0x3ff1 - uVar2 | (ushort)(uVar3 >> ((byte)uVar1 & 0x1f)) ^ 1;
    }
  }
  else {
    uVar4 = ((ulonglong)uVar3 | 0xfffffffffffffc00) << 0x35;
    uVar2 = 0x7fff;
  }
  *param_1 = uVar4;
  *(ushort *)(param_1 + 1) = uVar2 | (ushort)param_2 & 0x8000;
  return;
}

