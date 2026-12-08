
int FUN_140001cd0(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  longlong *plVar9;
  longlong *plVar10;
  longlong *plVar11;
  longlong lVar12;
  char *_Str;
  size_t sVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  
  plVar9 = (longlong *)FUN_140002900(0x18);
  if (plVar9 == (longlong *)0x0) {
    plVar9 = (longlong *)0x0;
  }
  else {
    *plVar9 = (longlong)geo::Shape::vftable;
    *(undefined4 *)(plVar9 + 1) = 10;
    DAT_140006250 = DAT_140006250 + 1;
    *plVar9 = (longlong)geo::Rect::vftable;
    *(int *)(plVar9 + 2) = param_1 + 2;
    *(undefined4 *)((longlong)plVar9 + 0x14) = 3;
  }
  plVar10 = (longlong *)FUN_140002900(0x20);
  if (plVar10 == (longlong *)0x0) {
    plVar10 = (longlong *)0x0;
  }
  else {
    iVar2 = param_1 + 1;
    *plVar10 = (longlong)geo::Shape::vftable;
    *(undefined4 *)(plVar10 + 1) = 0xb;
    DAT_140006250 = DAT_140006250 + 1;
    *(int *)(plVar10 + 2) = iVar2;
    *(int *)((longlong)plVar10 + 0x14) = iVar2;
    *plVar10 = (longlong)geo::Square::vftable;
    *(int *)(plVar10 + 3) = iVar2;
  }
  plVar11 = (longlong *)FUN_140002900(0x18);
  if (plVar11 == (longlong *)0x0) {
    plVar11 = (longlong *)0x0;
  }
  else {
    *plVar11 = (longlong)geo::Shape::vftable;
    *(undefined4 *)(plVar11 + 1) = 0xc;
    DAT_140006250 = DAT_140006250 + 1;
    *plVar11 = (longlong)geo::Circle::vftable;
    *(int *)(plVar11 + 2) = param_1;
  }
  lVar12 = __RTDynamicCast(plVar9,0,&geo::Shape::RTTI_Type_Descriptor,
                           &geo::Square::RTTI_Type_Descriptor,0);
  uVar14 = 200;
  if (lVar12 == 0) {
    lVar12 = __RTDynamicCast(plVar9,0,&geo::Shape::RTTI_Type_Descriptor,
                             &geo::Rect::RTTI_Type_Descriptor,0);
    if (lVar12 == 0) {
      lVar12 = __RTDynamicCast(plVar9,0,&geo::Shape::RTTI_Type_Descriptor,
                               &geo::Circle::RTTI_Type_Descriptor,0);
      uVar15 = -(uint)(lVar12 != 0) & 300;
    }
    else {
      uVar15 = 200;
    }
  }
  else {
    uVar15 = *(int *)(lVar12 + 0x18) + 100;
  }
  lVar12 = *plVar9;
  iVar2 = (**(code **)(lVar12 + 8))(plVar9);
  iVar3 = (**(code **)(lVar12 + 0x10))(plVar9);
  lVar12 = __RTDynamicCast(plVar10,0,&geo::Shape::RTTI_Type_Descriptor,
                           &geo::Square::RTTI_Type_Descriptor,0);
  if (lVar12 == 0) {
    lVar12 = __RTDynamicCast(plVar10,0,&geo::Shape::RTTI_Type_Descriptor,
                             &geo::Rect::RTTI_Type_Descriptor,0);
    if (lVar12 == 0) {
      lVar12 = __RTDynamicCast(plVar10,0,&geo::Shape::RTTI_Type_Descriptor,
                               &geo::Circle::RTTI_Type_Descriptor,0);
      uVar16 = -(uint)(lVar12 != 0) & 300;
    }
    else {
      uVar16 = 200;
    }
  }
  else {
    uVar16 = *(int *)(lVar12 + 0x18) + 100;
  }
  lVar12 = *plVar10;
  iVar4 = (**(code **)(lVar12 + 8))(plVar10);
  iVar5 = (**(code **)(lVar12 + 0x10))(plVar10);
  lVar12 = __RTDynamicCast(plVar11,0,&geo::Shape::RTTI_Type_Descriptor,
                           &geo::Square::RTTI_Type_Descriptor,0);
  if (lVar12 == 0) {
    lVar12 = __RTDynamicCast(plVar11,0,&geo::Shape::RTTI_Type_Descriptor,
                             &geo::Rect::RTTI_Type_Descriptor,0);
    if (lVar12 == 0) {
      lVar12 = __RTDynamicCast(plVar11,0,&geo::Shape::RTTI_Type_Descriptor,
                               &geo::Circle::RTTI_Type_Descriptor,0);
      uVar14 = -(uint)(lVar12 != 0) & 300;
    }
  }
  else {
    uVar14 = *(int *)(lVar12 + 0x18) + 100;
  }
  iVar6 = (**(code **)(*plVar11 + 0x10))(plVar11);
  iVar7 = (**(code **)(*plVar11 + 8))(plVar11);
  lVar12 = __RTtypeid(plVar10);
  _Str = (char *)__std_type_info_name(lVar12 + 8,&DAT_140006260);
  sVar13 = strlen(_Str);
  plVar9[2] = CONCAT44((int)((ulonglong)plVar9[2] >> 0x20) + param_1,(int)plVar9[2] + param_1);
  iVar1 = DAT_140006250;
  iVar8 = (**(code **)(*plVar9 + 8))(plVar9);
  (**(code **)*plVar9)(plVar9,1);
  (**(code **)*plVar10)(plVar10,1);
  if (plVar11 != (longlong *)0x0) {
    (**(code **)*plVar11)(plVar11,1);
  }
  return DAT_140006250 +
         iVar1 + iVar8 + (int)sVar13 +
         uVar14 + iVar6 + iVar7 + iVar4 + uVar16 + iVar5 + iVar2 + uVar15 + iVar3;
}

