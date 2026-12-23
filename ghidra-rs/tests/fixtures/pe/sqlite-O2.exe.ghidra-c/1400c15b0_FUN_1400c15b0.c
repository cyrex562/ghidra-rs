
void FUN_1400c15b0(longlong *param_1,int param_2,char *param_3,longlong param_4,char *param_5,
                  char *param_6,char *param_7)

{
  longlong lVar1;
  int iVar2;
  bool bVar3;
  undefined7 extraout_var;
  ulonglong uVar4;
  longlong lVar5;
  int iVar6;
  uint uVar7;
  longlong *local_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  longlong *local_88;
  code *local_80;
  code *local_78;
  undefined8 local_70;
  longlong **local_60;
  longlong local_58;
  char *local_50;
  int local_44;
  
  lVar1 = *param_1;
  if ((int)param_1[6] != 0) goto LAB_1400c15e9;
  local_98 = 0;
  uStack_90 = 0;
  local_a8 = 0;
  uStack_a0 = 0;
  local_b8 = 0;
  uStack_b0 = 0;
  uVar7 = 0;
  local_c0 = param_1;
  if (param_5 == (char *)0x0) {
LAB_1400c1656:
    if (param_6 == (char *)0x0) {
LAB_1400c1667:
      if (param_7 != (char *)0x0) {
        if (*param_7 == ';') {
          *param_7 = 't';
        }
        else {
          local_44 = param_2;
          bVar3 = FUN_140082ca0(&local_c0,(longlong)param_7);
          param_2 = local_44;
          if ((int)CONCAT71(extraout_var,bVar3) != 0) goto LAB_1400c15e9;
        }
      }
      if ((param_4 == 0) || (uVar4 = FUN_140080800(param_1), (int)uVar4 == 0)) {
        local_50 = param_3;
        local_44 = param_2;
        lVar5 = FUN_140073ba0(param_1);
        if ((int)param_1[5] < 4) {
          iVar6 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = (int)param_1[7] + 4;
        }
        else {
          iVar6 = *(int *)((longlong)param_1 + 0x2c);
          *(int *)((longlong)param_1 + 0x2c) = iVar6 + 4;
          *(int *)(param_1 + 5) = (int)param_1[5] + -4;
        }
        FUN_1400740c0((longlong)param_1,(longlong)param_5,iVar6);
        FUN_1400740c0((longlong)param_1,(longlong)param_6,iVar6 + 1);
        FUN_1400740c0((longlong)param_1,(longlong)param_7,iVar6 + 2);
        iVar2 = local_44;
        if (lVar5 != 0) {
          FUN_140078bf0(param_1,0,(iVar6 + 3) - (int)*local_50,iVar6 + 3,(int)*local_50,
                        (undefined8 *)local_50,0);
          FUN_140073be0(lVar5,0xa4,(uint)(iVar2 == 0x18));
        }
      }
    }
    else {
      if (*param_6 == ';') {
        *param_6 = 't';
        goto LAB_1400c1667;
      }
      local_98 = CONCAT44(local_98._4_4_,uVar7) & 0xfffffffff7ff6fef;
      local_88 = local_c0;
      local_78 = (code *)0x0;
      if ((uVar7 & 0x80000) == 0) {
        local_78 = FUN_1400853e0;
      }
      local_80 = FUN_140082ec0;
      local_70 = 0;
      local_60 = &local_c0;
      iVar6 = *(int *)((longlong)local_c0 + 0x114) + *(int *)(param_6 + 0x28);
      *(int *)((longlong)local_c0 + 0x114) = iVar6;
      if (*(int *)(*local_c0 + 0x94) < iVar6) {
        FUN_1400117e0(local_c0);
      }
      else {
        local_58 = param_4;
        local_50 = param_3;
        FUN_14007c080((longlong)&local_88,(longlong)param_6);
        *(int *)((longlong)local_88 + 0x114) =
             *(int *)((longlong)local_88 + 0x114) - *(int *)(param_6 + 0x28);
        *(uint *)(param_6 + 4) = *(uint *)(param_6 + 4) | (uint)local_98 & 0x8010;
        local_98 = CONCAT44(local_98._4_4_,uVar7 & 0x8009010 | (uint)local_98);
        if ((uStack_a0._4_4_ < 1) && (param_3 = local_50, param_4 = local_58, (int)local_88[6] < 1))
        goto LAB_1400c1667;
      }
    }
LAB_1400c15e9:
    if (param_5 == (char *)0x0) goto LAB_1400c15f9;
  }
  else {
    if (*param_5 == ';') {
      *param_5 = 't';
      goto LAB_1400c1656;
    }
    local_98 = 0;
    local_80 = FUN_140082ec0;
    local_78 = FUN_1400853e0;
    local_70 = 0;
    local_60 = &local_c0;
    iVar6 = *(int *)((longlong)param_1 + 0x114) + *(int *)(param_5 + 0x28);
    *(int *)((longlong)param_1 + 0x114) = iVar6;
    local_88 = param_1;
    if (*(int *)(lVar1 + 0x94) < iVar6) {
      FUN_1400117e0(param_1);
    }
    else {
      local_58 = param_4;
      local_50 = param_3;
      FUN_14007c080((longlong)&local_88,(longlong)param_5);
      *(int *)((longlong)local_88 + 0x114) =
           *(int *)((longlong)local_88 + 0x114) - *(int *)(param_5 + 0x28);
      *(uint *)(param_5 + 4) = *(uint *)(param_5 + 4) | (uint)local_98 & 0x8010;
      if ((uStack_a0._4_4_ < 1) &&
         (param_3 = local_50, param_4 = local_58, uVar7 = (uint)local_98, (int)local_88[6] < 1))
      goto LAB_1400c1656;
    }
  }
  FUN_14004fd70(lVar1,param_5);
LAB_1400c15f9:
  if (param_6 != (char *)0x0) {
    FUN_14004fd70(lVar1,param_6);
  }
  if (param_7 != (char *)0x0) {
    FUN_14004fd70(lVar1,param_7);
  }
  return;
}

