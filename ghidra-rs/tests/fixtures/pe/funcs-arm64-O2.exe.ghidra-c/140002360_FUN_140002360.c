
ulonglong FUN_140002360(ulonglong param_1)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  
  uVar4 = (uint)param_1;
  if (uVar4 != 0) {
    uVar5 = 0x11;
    uVar1 = uVar4 >> 0x10;
    if ((param_1 & 0xffff) != 0) {
      uVar5 = 1;
      uVar1 = uVar4;
    }
    bVar3 = (uVar1 & 0xff) != 0;
    uVar4 = uVar1 >> 8;
    if (bVar3) {
      uVar4 = uVar1;
    }
    uVar1 = uVar5 | 8;
    if (bVar3) {
      uVar1 = uVar5;
    }
    uVar5 = uVar1 | 4;
    uVar2 = uVar4 >> 4;
    if ((uVar4 & 0xf) != 0) {
      uVar5 = uVar1;
      uVar2 = uVar4;
    }
    bVar3 = (uVar2 & 3) != 0;
    uVar4 = uVar2 >> 2;
    if (bVar3) {
      uVar4 = uVar2;
    }
    uVar1 = uVar5 | 2;
    if (bVar3) {
      uVar1 = uVar5;
    }
    param_1 = (ulonglong)
              ((uVar1 - (uVar4 | 0xfffffffe)) - (uVar4 >> (ulonglong)((uVar4 ^ 0xffffffff) & 1) & 1)
              );
  }
  return param_1;
}

