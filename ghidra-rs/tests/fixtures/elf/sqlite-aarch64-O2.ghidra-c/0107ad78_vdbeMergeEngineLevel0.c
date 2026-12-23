
ulong vdbeMergeEngineLevel0(long param_1,uint param_2,long *param_3,undefined8 *param_4)

{
  long *plVar1;
  bool bVar2;
  int iVar3;
  ____u8 dest;
  ulong uVar4;
  int iVar5;
  long lVar6;
  usize len;
  long lVar7;
  ulong uVar8;
  long lVar9;
  long local_68;
  
  lVar6 = *param_3;
  iVar3 = 2;
  do {
    iVar5 = iVar3;
    iVar3 = iVar5 << 1;
  } while (iVar5 < (int)param_2);
  if ((DAT_011186d8 == (code *)0x0) || (iVar3 = (*DAT_011186d8)(100), iVar3 == 0)) {
    len = (usize)(iVar5 * 0x54 + 0x20);
    dest = (____u8)sqlite3Malloc(len);
    if (dest == (____u8)0x0) goto LAB_0107aea8;
    fastMemset(dest,0,len);
    *(int *)dest = iVar5;
    *(____u8 *)(dest + 0x18) = dest + 0x20;
    *param_4 = dest;
    dest[8] = 0;
    dest[9] = 0;
    dest[10] = 0;
    dest[0xb] = 0;
    dest[0xc] = 0;
    dest[0xd] = 0;
    dest[0xe] = 0;
    dest[0xf] = 0;
    *(____u8 *)(dest + 0x10) = dest + 0x20 + (long)iVar5 * 0x50;
    if ((int)param_2 < 1) {
      uVar4 = 0;
      bVar2 = true;
    }
    else {
      lVar7 = 0;
      uVar8 = 1;
      do {
        lVar9 = *(long *)(dest + 0x18);
        plVar1 = (long *)(lVar9 + lVar7);
        uVar4 = vdbePmaReaderSeek(param_1,lVar9 + lVar7,param_1 + 0x48,lVar6);
        if ((int)uVar4 != 0) {
LAB_0107aeb8:
          lVar6 = plVar1[1];
          goto LAB_0107aecc;
        }
        local_68 = 0;
        uVar4 = vdbePmaReadVarint(lVar9 + lVar7,&local_68);
        plVar1[1] = local_68 + *plVar1;
        if ((int)uVar4 != 0) goto LAB_0107aeb8;
        uVar4 = vdbePmaReaderNext(lVar9 + lVar7);
        bVar2 = (int)uVar4 == 0;
        lVar6 = *(long *)(lVar9 + lVar7 + 8);
        if (param_2 <= uVar8) break;
        lVar7 = lVar7 + 0x50;
        uVar8 = uVar8 + 1;
      } while ((int)uVar4 == 0);
    }
    if (bVar2) goto LAB_0107aee0;
  }
  else {
LAB_0107aea8:
    dest = (____u8)0x0;
    *param_4 = 0;
    uVar4 = 7;
  }
LAB_0107aecc:
  uVar4 = uVar4 & 0xffffffff;
  vdbeMergeEngineFree(dest);
  *param_4 = 0;
LAB_0107aee0:
  *param_3 = lVar6;
  return uVar4;
}

