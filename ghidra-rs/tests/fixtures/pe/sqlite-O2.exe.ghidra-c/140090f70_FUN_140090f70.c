
int FUN_140090f70(longlong *param_1,longlong param_2,char *param_3,int param_4,int param_5)

{
  int iVar1;
  char *pcVar2;
  byte *pbVar3;
  longlong lVar4;
  int iVar5;
  ulonglong uVar6;
  longlong *local_98;
  int local_90;
  int local_8c;
  undefined4 local_88;
  undefined8 local_80;
  longlong *local_78;
  code *local_70;
  code *local_68;
  short local_54;
  undefined8 local_50;
  int local_44;
  
  if (param_3 == (char *)0x0) {
    return 0;
  }
  if ((*(uint *)(param_2 + 4) & 0x2002000) != 0) {
    return 0;
  }
  if (*(longlong *)(param_2 + 0x50) == 0) {
    if ((*(longlong *)(param_2 + 0x70) != 0) &&
       (*(longlong *)(*(longlong *)(param_2 + 0x70) + 0x10) == 0)) {
      return 0;
    }
  }
  else {
    lVar4 = param_2;
    do {
      if (*(longlong *)(lVar4 + 0x70) != 0) {
        return 0;
      }
      lVar4 = *(longlong *)(lVar4 + 0x50);
    } while (lVar4 != 0);
  }
  if (*(longlong *)(param_2 + 0x60) != 0) {
    return 0;
  }
  iVar5 = 0;
  if (*param_3 == ',') {
    iVar5 = 0;
    do {
      iVar1 = FUN_140090f70(param_1,param_2,*(char **)(param_3 + 0x18),param_4,param_5);
      iVar5 = iVar5 + iVar1;
      param_3 = *(char **)(param_3 + 0x10);
    } while (*param_3 == ',');
  }
  if (param_5 == 0) {
    if ((*(uint *)(param_3 + 4) & 1) == 0) goto LAB_140091061;
  }
  else {
    if ((*(uint *)(param_3 + 4) & 1) == 0) {
      return 0;
    }
    if (*(int *)(param_3 + 0x34) != param_4) {
      return 0;
    }
  }
  if (*(int *)(param_3 + 0x34) != param_4) {
    return 0;
  }
LAB_140091061:
  local_54 = 3;
  local_70 = FUN_14007bef0;
  local_68 = FUN_14007c060;
  local_50 = CONCAT44(local_50._4_4_,param_4);
  FUN_14007c080((longlong)&local_78,(longlong)param_3);
  if (local_54 != 0) {
    *(byte *)(param_2 + 7) = *(byte *)(param_2 + 7) | 1;
    local_44 = iVar5 + 1;
    do {
      pbVar3 = (byte *)FUN_14007fd20(*param_1,param_3,0,(undefined8 *)0x0);
      FUN_14008da10((char *)pbVar3,-1);
      local_88 = 0;
      local_80 = *(undefined8 *)(param_2 + 0x20);
      local_98 = param_1;
      local_90 = param_4;
      local_8c = param_4;
      pbVar3 = FUN_14009a5a0(&local_98,pbVar3);
      if (*(longlong *)(param_2 + 0x70) != 0) {
        local_50 = *(undefined8 *)(*(longlong *)(param_2 + 0x70) + 0x10);
        local_54 = 1;
        local_70 = FUN_14009bb90;
        local_68 = (code *)0x0;
        local_78 = param_1;
        if ((pbVar3 != (byte *)0x0) &&
           (FUN_14007c080((longlong)&local_78,(longlong)pbVar3), local_54 == 0)) {
          FUN_14004fd70(*param_1,(char *)pbVar3);
          return iVar5;
        }
      }
      uVar6 = (ulonglong)(*(uint *)(param_2 + 4) & 8);
      pcVar2 = FUN_140068ef0(param_1,*(char **)(param_2 + 0x30 + uVar6 * 2),(char *)pbVar3);
      *(char **)(param_2 + 0x30 + uVar6 * 2) = pcVar2;
      param_2 = *(longlong *)(param_2 + 0x50);
    } while (param_2 != 0);
    iVar5 = local_44;
  }
  return iVar5;
}

