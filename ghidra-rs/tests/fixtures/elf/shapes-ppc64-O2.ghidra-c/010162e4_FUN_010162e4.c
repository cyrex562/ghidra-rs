
void FUN_010162e4(long param_1,c_int param_2,int param_3,int param_4,ulong param_5)

{
  uint uVar1;
  uint uVar2;
  long lVar3;
  undefined1 *apuStack_128 [32];
  
  if (param_4 < param_3 && (param_5 & 0x12000) == 0) {
    uVar2 = param_3 - param_4;
    uVar1 = 0x100;
    if (uVar2 < 0x100) {
      uVar1 = uVar2;
    }
    fastMemset((____u8)apuStack_128,param_2,(ulong)uVar1);
    if (uVar2 >= 0x100) {
      lVar3 = (ulong)((param_3 - param_4) - 0x100U >> 8) + 1;
      do {
        apuStack_128[0] = &_TOC_;
        if ((*(byte *)(param_1 + 3) & 0x20) == 0) {
          FUN_010167d0(apuStack_128,0x100,param_1);
        }
        lVar3 = lVar3 + -1;
        uVar2 = uVar2 - 0x100;
      } while (lVar3 != 0);
    }
    apuStack_128[0] = &_TOC_;
    if ((*(byte *)(param_1 + 3) & 0x20) == 0) {
      FUN_010167d0(apuStack_128,uVar2,param_1);
    }
  }
  return;
}

