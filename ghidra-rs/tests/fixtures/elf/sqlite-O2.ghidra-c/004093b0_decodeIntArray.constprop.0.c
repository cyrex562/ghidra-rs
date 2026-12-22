
void decodeIntArray_constprop_0(byte *param_1,uint param_2,long param_3,long param_4)

{
  byte bVar1;
  undefined2 uVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  ulong uVar6;
  long in_FS_OFFSET;
  int local_24;
  long local_20;
  
  uVar6 = (ulong)param_2;
  lVar5 = 1;
  bVar1 = *param_1;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (bVar1 != 0) {
    do {
      iVar3 = (int)(char)bVar1;
      iVar4 = 0;
      if (iVar3 - 0x30U < 10) {
        do {
          param_1 = param_1 + 1;
          iVar4 = iVar3 + -0x30 + iVar4 * 10;
          iVar3 = (int)(char)*param_1;
        } while (iVar3 - 0x30U < 10);
      }
      else {
        iVar4 = 0;
      }
      uVar2 = sqlite3LogEst(iVar4);
      *(undefined2 *)(param_3 + -2 + lVar5 * 2) = uVar2;
      bVar1 = *param_1;
      if (bVar1 == 0x20) {
        bVar1 = param_1[1];
        param_1 = param_1 + 1;
      }
      iVar4 = (int)lVar5;
      lVar5 = lVar5 + 1;
    } while (bVar1 != 0 && iVar4 < (int)uVar6);
  }
  *(byte *)(param_4 + 99) = *(byte *)(param_4 + 99) & 0xbb;
  bVar1 = *param_1;
  while (bVar1 != 0) {
    iVar4 = patternCompare("unordered*",param_1,&globInfo,0x5b);
    if (iVar4 == 0) {
      *(byte *)(param_4 + 99) = *(byte *)(param_4 + 99) | 4;
    }
    else {
      iVar4 = patternCompare(&DAT_004b7060,param_1,&globInfo,0x5b);
      if (iVar4 == 0) {
        local_24 = 0;
        sqlite3GetInt32(param_1 + 3,&local_24);
        iVar4 = local_24;
        if (local_24 < 2) {
          iVar4 = 2;
        }
        uVar2 = sqlite3LogEst((long)iVar4);
        *(undefined2 *)(param_4 + 0x5c) = uVar2;
      }
      else {
        iVar4 = patternCompare("noskipscan*",param_1,&globInfo,0x5b);
        if (iVar4 == 0) {
          *(byte *)(param_4 + 99) = *(byte *)(param_4 + 99) | 0x40;
        }
      }
    }
    for (; (*param_1 & 0xdf) != 0; param_1 = param_1 + 1) {
    }
    if (*param_1 != 0x20) break;
    do {
      bVar1 = param_1[1];
      param_1 = param_1 + 1;
    } while (bVar1 == 0x20);
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

