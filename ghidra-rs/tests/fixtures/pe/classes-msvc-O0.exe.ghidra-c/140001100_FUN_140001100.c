
int FUN_140001100(undefined8 param_1)

{
  int iVar1;
  longlong lVar2;
  
  lVar2 = __RTDynamicCast(param_1,0,&geo::Shape::RTTI_Type_Descriptor,
                          &geo::Square::RTTI_Type_Descriptor,0);
  if (lVar2 == 0) {
    lVar2 = __RTDynamicCast(param_1,0,&geo::Shape::RTTI_Type_Descriptor,
                            &geo::Rect::RTTI_Type_Descriptor,0);
    if (lVar2 == 0) {
      lVar2 = __RTDynamicCast(param_1,0,&geo::Shape::RTTI_Type_Descriptor,
                              &geo::Circle::RTTI_Type_Descriptor,0);
      if (lVar2 == 0) {
        iVar1 = 0;
      }
      else {
        iVar1 = 300;
      }
    }
    else {
      iVar1 = 200;
    }
  }
  else {
    iVar1 = FUN_140004ea0(lVar2);
    iVar1 = iVar1 + 100;
  }
  return iVar1;
}

