
void FUN_1400c2680(longlong *param_1,int param_2,undefined4 param_3,longlong param_4)

{
  int iVar1;
  int iVar2;
  longlong *plVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  longlong *plVar8;
  undefined2 local_48;
  int local_44;
  
  lVar6 = *param_1;
  plVar3 = (longlong *)param_1[2];
  if (plVar3 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar6 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar3 = FUN_1400119b0(param_1);
    if (plVar3 == (longlong *)0x0) {
      return;
    }
  }
  lVar7 = (longlong)param_2 * 0x20;
  lVar5 = *(longlong *)(*(longlong *)(lVar6 + 0x20) + lVar7);
  plVar8 = (longlong *)(*(longlong *)(lVar6 + 0x20) + lVar7);
  lVar4 = FUN_14001a970(lVar6,(byte *)"sqlite_stat1",lVar5);
  if (lVar4 == 0) {
    FUN_140082750(param_1,"CREATE TABLE %Q.%s(%s)",lVar5,"sqlite_stat1");
    local_44 = *(int *)((longlong)param_1 + 0x7c);
    local_48 = 0x10;
  }
  else {
    local_44 = *(int *)(lVar4 + 0x28);
    if ((param_2 != 1) &&
       (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + lVar7) + 0x11) != '\0')) {
      FUN_1400745f0(param_1,param_2,local_44,'\x01',"sqlite_stat1");
    }
    if (param_4 == 0) {
      iVar2 = (int)plVar3[0x13];
      lVar5 = (longlong)iVar2;
      if (iVar2 < *(int *)((longlong)plVar3 + 0x9c)) {
        *(int *)(plVar3 + 0x13) = iVar2 + 1;
        lVar4 = plVar3[0x12];
        *(undefined4 *)(lVar4 + lVar5 * 0x18) = 0x8f;
        *(int *)(lVar4 + 4 + lVar5 * 0x18) = local_44;
        *(int *)(lVar4 + 8 + lVar5 * 0x18) = param_2;
        *(undefined4 *)(lVar4 + 0xc + lVar5 * 0x18) = 0;
        *(undefined8 *)(lVar4 + 0x10 + lVar5 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar3,0x8f,local_44,param_2,0);
      }
    }
    else {
      FUN_140082750(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",*plVar8,"sqlite_stat1");
    }
    local_48 = 0;
  }
  lVar5 = FUN_14001a970(lVar6,(byte *)"sqlite_stat4",*plVar8);
  if (lVar5 != 0) {
    iVar2 = *(int *)(lVar5 + 0x28);
    if ((param_2 != 1) &&
       (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + lVar7) + 0x11) != '\0')) {
      FUN_1400745f0(param_1,param_2,iVar2,'\x01',"sqlite_stat4");
    }
    if (param_4 == 0) {
      iVar1 = (int)plVar3[0x13];
      lVar5 = (longlong)iVar1;
      if (iVar1 < *(int *)((longlong)plVar3 + 0x9c)) {
        *(int *)(plVar3 + 0x13) = iVar1 + 1;
        lVar4 = plVar3[0x12];
        *(undefined4 *)(lVar4 + lVar5 * 0x18) = 0x8f;
        *(int *)(lVar4 + 4 + lVar5 * 0x18) = iVar2;
        *(int *)(lVar4 + 8 + lVar5 * 0x18) = param_2;
        *(undefined4 *)(lVar4 + 0xc + lVar5 * 0x18) = 0;
        *(undefined8 *)(lVar4 + 0x10 + lVar5 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar3,0x8f,iVar2,param_2,0);
      }
    }
    else {
      FUN_140082750(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",*plVar8,"sqlite_stat4");
    }
  }
  lVar6 = FUN_14001a970(lVar6,(byte *)"sqlite_stat3",*plVar8);
  if (lVar6 != 0) {
    iVar2 = *(int *)(lVar6 + 0x28);
    if ((param_2 != 1) &&
       (*(char *)(*(longlong *)(*(longlong *)(*param_1 + 0x20) + 8 + lVar7) + 0x11) != '\0')) {
      FUN_1400745f0(param_1,param_2,iVar2,'\x01',"sqlite_stat3");
    }
    if (param_4 == 0) {
      iVar1 = (int)plVar3[0x13];
      lVar6 = (longlong)iVar1;
      if (iVar1 < *(int *)((longlong)plVar3 + 0x9c)) {
        *(int *)(plVar3 + 0x13) = iVar1 + 1;
        lVar5 = plVar3[0x12];
        *(undefined4 *)(lVar5 + lVar6 * 0x18) = 0x8f;
        *(int *)(lVar5 + 4 + lVar6 * 0x18) = iVar2;
        *(int *)(lVar5 + 8 + lVar6 * 0x18) = param_2;
        *(undefined4 *)(lVar5 + 0xc + lVar6 * 0x18) = 0;
        *(undefined8 *)(lVar5 + 0x10 + lVar6 * 0x18) = 0;
      }
      else {
        FUN_1400535b0((longlong)plVar3,0x8f,iVar2,param_2,0);
      }
    }
    else {
      FUN_140082750(param_1,"DELETE FROM %Q.%s WHERE %s=%Q",*plVar8,"sqlite_stat3");
    }
  }
  iVar2 = (int)plVar3[0x13];
  if (iVar2 < *(int *)((longlong)plVar3 + 0x9c)) {
    lVar5 = (longlong)iVar2;
    *(int *)(plVar3 + 0x13) = iVar2 + 1;
    lVar6 = plVar3[0x12];
    *(undefined4 *)(lVar6 + lVar5 * 0x18) = 0x65;
    *(undefined4 *)(lVar6 + 4 + lVar5 * 0x18) = param_3;
    *(int *)(lVar6 + 8 + lVar5 * 0x18) = local_44;
    *(int *)(lVar6 + 0xc + lVar5 * 0x18) = param_2;
    *(undefined8 *)(lVar6 + 0x10 + lVar5 * 0x18) = 0;
  }
  else {
    iVar2 = FUN_1400535b0((longlong)plVar3,0x65,param_3,local_44,param_2);
  }
  if (*(char *)(*plVar3 + 99) == '\0') {
    lVar6 = plVar3[0x12];
    *(undefined1 *)(lVar6 + 1 + (longlong)iVar2 * 0x18) = 0xfd;
    *(undefined4 *)(lVar6 + 0x10 + (longlong)iVar2 * 0x18) = 3;
  }
  if (0 < (longlong)(int)plVar3[0x13]) {
    *(undefined2 *)(plVar3[0x12] + -0x16 + (longlong)(int)plVar3[0x13] * 0x18) = local_48;
  }
  return;
}

