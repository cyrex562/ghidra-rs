
char * __cdecl FUN_00401d30(int param_1)

{
  char *pcVar1;
  char cVar2;
  int *piVar3;
  int iVar4;
  int iVar5;
  char *pcVar6;
  uint uVar7;
  int iVar8;
  int local_3c;
  int local_38;
  undefined4 *local_34;
  int *local_30;
  int *local_2c [3];
  int local_20;
  int iStack_1c;
  int iStack_18;
  int iStack_14;
  
  local_30 = (int *)FUN_004025e0(0x10);
  local_20 = param_1;
  iStack_1c = param_1;
  iStack_18 = param_1;
  iStack_14 = param_1;
  if (local_30 == (int *)0x0) {
    local_30 = (int *)0x0;
  }
  else {
    *local_30 = (int)geo::Shape::vftable;
    local_30[1] = 10;
    DAT_004061d0 = DAT_004061d0 + 1;
    *local_30 = (int)geo::Rect::vftable;
    local_30[2] = param_1 + 2;
    local_30[3] = 3;
  }
  local_2c[0] = local_30;
  local_34 = (undefined4 *)FUN_004025e0(0x14);
  if (local_34 == (undefined4 *)0x0) {
    local_34 = (undefined4 *)0x0;
  }
  else {
    iVar4 = param_1 + 1;
    *local_34 = geo::Shape::vftable;
    local_34[1] = 0xb;
    DAT_004061d0 = DAT_004061d0 + 1;
    local_34[2] = iVar4;
    local_34[3] = iVar4;
    *local_34 = geo::Square::vftable;
    local_34[4] = iVar4;
  }
  local_2c[1] = local_34;
  local_2c[2] = (int *)FUN_004025e0(0xc);
  if (local_2c[2] == (undefined4 *)0x0) {
    local_2c[2] = (undefined4 *)0x0;
  }
  else {
    *local_2c[2] = (int)geo::Shape::vftable;
    local_2c[2][1] = 0xc;
    DAT_004061d0 = DAT_004061d0 + 1;
    *local_2c[2] = (int)geo::Circle::vftable;
    local_2c[2][2] = param_1;
  }
  local_3c = 0;
  local_38 = 0;
  do {
    piVar3 = local_2c[local_38];
    iVar4 = __RTDynamicCast(piVar3,0,&geo::Shape::RTTI_Type_Descriptor,
                            &geo::Square::RTTI_Type_Descriptor,0);
    if (iVar4 == 0) {
      iVar4 = __RTDynamicCast(piVar3,0,&geo::Shape::RTTI_Type_Descriptor,
                              &geo::Rect::RTTI_Type_Descriptor,0);
      if (iVar4 == 0) {
        iVar4 = __RTDynamicCast(piVar3,0,&geo::Shape::RTTI_Type_Descriptor,
                                &geo::Circle::RTTI_Type_Descriptor,0);
        uVar7 = -(uint)(iVar4 != 0) & 300;
      }
      else {
        uVar7 = 200;
      }
    }
    else {
      uVar7 = *(int *)(iVar4 + 0x10) + 100;
    }
    iVar4 = (**(code **)(*piVar3 + 8))();
    iVar5 = (**(code **)(*piVar3 + 4))();
    local_3c = local_3c + iVar5 + iVar4 + uVar7;
    local_38 = local_38 + 1;
  } while (local_38 < 3);
  iVar4 = __RTtypeid(local_34);
  pcVar6 = (char *)__std_type_info_name(iVar4 + 4,&DAT_004061e0);
  pcVar1 = pcVar6 + 1;
  do {
    cVar2 = *pcVar6;
    pcVar6 = pcVar6 + 1;
  } while (cVar2 != '\0');
  *(ulonglong *)(local_30 + 2) =
       CONCAT44((int)((ulonglong)*(undefined8 *)(local_30 + 2) >> 0x20) + iStack_1c,
                (int)*(undefined8 *)(local_30 + 2) + local_20);
  iVar4 = DAT_004061d0;
  iVar5 = (**(code **)(*local_30 + 4))();
  iVar8 = 0;
  do {
    if (local_2c[iVar8] != (int *)0x0) {
      (**(code **)*local_2c[iVar8])(1);
    }
    iVar8 = iVar8 + 1;
  } while (iVar8 < 3);
  return pcVar6 + DAT_004061d0 + local_3c + ((iVar5 + iVar4) - (int)pcVar1);
}

