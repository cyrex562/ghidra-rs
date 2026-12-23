
/* WARNING: Type propagation algorithm not settling */

ulong btreeOverwriteContent(long param_1,____u8 param_2,long param_3,int param_4,uint param_5)

{
  uint uVar1;
  c_int cVar2;
  int iVar3;
  ulong uVar4;
  long lVar5;
  long lVar6;
  usize len;
  long lVar7;
  
  iVar3 = *(int *)(param_3 + 0x24);
  uVar1 = iVar3 - param_4;
  if (uVar1 == 0 || iVar3 < param_4) {
    if ((int)param_5 < 1) {
      return 0;
    }
    len = (usize)(int)param_5;
    uVar4 = (ulong)param_5;
    while (*param_2 == 0) {
      uVar4 = uVar4 - 1;
      param_2 = param_2 + 1;
      len = len - 1;
      if (uVar4 == 0) {
        return 0;
      }
    }
    lVar7 = *(long *)(param_1 + 0x70);
    lVar5 = *(long *)(lVar7 + 0x28);
    if (((*(ushort *)(lVar7 + 0x34) >> 2 & 1) == 0) ||
       (*(uint *)(lVar5 + 0x20) < *(uint *)(lVar7 + 0x30))) {
      if (*(uint *)(lVar5 + 0x30) != 0) {
        return (ulong)*(uint *)(lVar5 + 0x30);
      }
      if (*(uint *)(lVar5 + 0xc0) < *(uint *)(lVar5 + 0xb8)) {
        uVar4 = pagerWriteLargeSector();
      }
      else {
        uVar4 = pager_write(lVar7);
      }
    }
    else {
      if (*(int *)(lVar5 + 0x80) == 0) goto LAB_01078a80;
      uVar4 = subjournalPageIfRequired(lVar7);
    }
    if ((int)uVar4 != 0) {
      return uVar4;
    }
LAB_01078a80:
    fastMemset(param_2,0,len);
    return 0;
  }
  if (param_5 - uVar1 != 0 && (int)uVar1 <= (int)param_5) {
    uVar4 = btreeOverwriteContent(param_1,param_2 + uVar1,param_3,iVar3,param_5 - uVar1);
    if ((int)uVar4 != 0) {
      return uVar4;
    }
    param_5 = uVar1;
  }
  lVar7 = *(long *)(param_3 + 0x10);
  cVar2 = bcmp(param_2,(u8 *)(lVar7 + param_4),(long)(int)param_5);
  if (cVar2 == 0) {
    return 0;
  }
  lVar5 = *(long *)(param_1 + 0x70);
  lVar6 = *(long *)(lVar5 + 0x28);
  if (((*(ushort *)(lVar5 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar6 + 0x20) < *(uint *)(lVar5 + 0x30))) {
    if (*(uint *)(lVar6 + 0x30) != 0) {
      return (ulong)*(uint *)(lVar6 + 0x30);
    }
    if (*(uint *)(lVar6 + 0xc0) < *(uint *)(lVar6 + 0xb8)) {
      uVar4 = pagerWriteLargeSector();
      iVar3 = (int)uVar4;
    }
    else {
      uVar4 = pager_write(lVar5);
      iVar3 = (int)uVar4;
    }
  }
  else {
    if (*(int *)(lVar6 + 0x80) == 0) goto LAB_01078a50;
    uVar4 = subjournalPageIfRequired(lVar5);
    iVar3 = (int)uVar4;
  }
  if (iVar3 != 0) {
    return uVar4;
  }
  lVar7 = *(long *)(param_3 + 0x10);
LAB_01078a50:
  memmoveFast(param_2,(____u8)(lVar7 + param_4),(long)(int)param_5);
  return 0;
}

