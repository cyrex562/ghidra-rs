
uint _main(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  ulong uVar5;
  long lVar6;
  uint uVar7;
  long lVar8;
  long lVar9;
  
                    /* local function entry for global function main at {@address 01011c50} */
  uVar7 = 0;
  if (-0x14 < param_1) {
    lVar6 = (ulong)(param_1 + 0x13U & ~((int)(param_1 + 0x13U) >> 0x1f)) + 1;
    uVar5 = 0;
    uVar7 = 0;
    do {
      iVar4 = (int)uVar5;
      lVar8 = (long)iVar4;
      lVar9 = (long)(int)(iVar4 - ((int)((uVar5 & 0xffffffff) / 9) +
                                  ((uint)(((uVar5 & 0xffffffff) * 0x38e38e39 >> 0x20) << 2) &
                                  0xfffffff8)));
      iVar1 = _dispatch8(lVar9,lVar8);
      iVar2 = _dispatch_offset(lVar8 + ((uVar5 & 0xffffffff) / 0x14) * -0x14 & 0xffffffff,lVar8);
      iVar3 = _dispatch_fall(lVar9,lVar8);
      iVar4 = _classify_char((long)(iVar4 + (int)((uVar5 & 0xffffffff) / 0xc) * -0xc + 0x61));
      lVar6 = lVar6 + -1;
      uVar7 = iVar1 + uVar7 + iVar2 + iVar3 + iVar4;
      uVar5 = lVar8 + 1;
    } while (lVar6 != 0);
  }
  _printf((char *)0xff82c0,(long)(int)uVar7);
  return uVar7 & 1;
}

