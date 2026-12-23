
undefined8 readJournalHdr(long param_1,int param_2,long param_3,uint *param_4,uint *param_5)

{
  uint uVar1;
  undefined8 uVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  uint local_40;
  long local_3c;
  uint local_34;
  
  if (*(long *)(param_1 + 0x60) == 0) {
    uVar3 = (ulong)*(uint *)(param_1 + 0xb8);
    lVar5 = 0;
  }
  else {
    uVar3 = (ulong)*(uint *)(param_1 + 0xb8);
    lVar5 = 0;
    if (uVar3 != 0) {
      lVar5 = (*(long *)(param_1 + 0x60) + -1) / (long)uVar3;
    }
    lVar5 = uVar3 + uVar3 * lVar5;
  }
  *(long *)(param_1 + 0x60) = lVar5;
  if (param_3 < (long)(lVar5 + uVar3)) {
LAB_01056898:
    uVar2 = 0x65;
  }
  else {
    if ((param_2 != 0) || (lVar5 != *(long *)(param_1 + 0x68))) {
      uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                        (*(long **)(param_1 + 0x50),&local_3c,8,lVar5);
      if ((int)uVar2 != 0) {
        return uVar2;
      }
      if (local_3c != -0x289c5edf06fa2a27) goto LAB_01056898;
    }
    uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                      (*(long **)(param_1 + 0x50),&local_34,4,lVar5 + 8);
    if ((int)uVar2 == 0) {
      uVar1 = (local_34 & 0xff00ff00) >> 8 | (local_34 & 0xff00ff) << 8;
      *param_4 = uVar1 >> 0x10 | uVar1 << 0x10;
      uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                        (*(long **)(param_1 + 0x50),&local_34,4,lVar5 + 0xc);
      if ((int)uVar2 == 0) {
        uVar1 = (local_34 & 0xff00ff00) >> 8 | (local_34 & 0xff00ff) << 8;
        *(uint *)(param_1 + 0x38) = uVar1 >> 0x10 | uVar1 << 0x10;
        uVar2 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                          (*(long **)(param_1 + 0x50),&local_34,4,lVar5 + 0x10);
        if ((int)uVar2 == 0) {
          uVar1 = (local_34 & 0xff00ff00) >> 8 | (local_34 & 0xff00ff) << 8;
          *param_5 = uVar1 >> 0x10 | uVar1 << 0x10;
          lVar4 = *(long *)(param_1 + 0x60);
          if (lVar4 == 0) {
            uVar2 = read32bits(*(undefined8 *)(param_1 + 0x50),lVar5 + 0x14,&local_40);
            if ((int)uVar2 != 0) {
              return uVar2;
            }
            uVar2 = read32bits(*(undefined8 *)(param_1 + 0x50),lVar5 + 0x18,&local_34);
            if ((int)uVar2 != 0) {
              return uVar2;
            }
            if (local_34 == 0) {
              local_34 = *(uint *)(param_1 + 0xc0);
            }
            if (local_34 - 0x10001 < 0xffff01ff) {
              return 0x65;
            }
            if (local_40 - 0x10001 < 0xffff001f) {
              return 0x65;
            }
            if ((local_34 + 0x1ffff & local_34) != 0) {
              return 0x65;
            }
            if ((local_40 + 0x1ffff & local_40) != 0) {
              return 0x65;
            }
            uVar2 = sqlite3PagerSetPagesize(param_1,&local_34,0xffffffff);
            lVar4 = *(long *)(param_1 + 0x60);
            *(uint *)(param_1 + 0xb8) = local_40;
          }
          else {
            local_40 = *(uint *)(param_1 + 0xb8);
            uVar2 = 0;
          }
          *(ulong *)(param_1 + 0x60) = lVar4 + (ulong)local_40;
        }
      }
    }
  }
  return uVar2;
}

