
____u8 sqlite3AllocateIndexObject(long param_1,ulong param_2,int param_3,long *param_4)

{
  ____u8 puVar1;
  ____u8 puVar2;
  ____u8 dest;
  ulong uVar3;
  usize len;
  ulong uVar4;
  int iVar5;
  ulong uVar6;
  
  uVar3 = param_2 & 0xffffffff;
  uVar4 = -(uVar3 >> 0xf & 1) & 0xfffffffffffe0000 | (param_2 & 0xffff) << 1;
  uVar6 = -(uVar3 >> 0xf & 1) & 0xfffffffffff80000 | (param_2 & 0xffff) << 3;
  iVar5 = (int)uVar6 + ((int)uVar4 + (int)(short)param_2 + (int)(uVar4 + 2) + 7U & 0xfffffff8) +
          0x70;
  len = (usize)(param_3 + iVar5);
  if (param_1 == 0) {
    dest = (____u8)sqlite3Malloc(len);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(param_1,len);
  }
  if (dest != (____u8)0x0) {
    fastMemset(dest,0,len);
    puVar1 = dest + 0x70;
    *(short *)(dest + 0x60) = (short)uVar3;
    puVar2 = puVar1 + uVar6;
    *(____u8 *)(dest + 8) = puVar2 + uVar4 + 2;
    *(____u8 *)(dest + 0x10) = puVar2;
    *(____u8 *)(dest + 0x38) = puVar2 + uVar4 + 2 + uVar4;
    *(____u8 *)(dest + 0x40) = puVar1;
    *(short *)(dest + 0x5e) = (short)param_2 + -1;
    *param_4 = (long)(dest + iVar5);
  }
  return dest;
}

