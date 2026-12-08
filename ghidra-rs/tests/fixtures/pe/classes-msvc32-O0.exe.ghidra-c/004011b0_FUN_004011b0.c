
int __thiscall FUN_004011b0(void *this,undefined4 param_1)

{
  int iVar1;
  
  iVar1 = __RTDynamicCast(param_1,0,&geo::Shape::RTTI_Type_Descriptor,
                          &geo::Square::RTTI_Type_Descriptor,0,this);
  if (iVar1 == 0) {
    iVar1 = __RTDynamicCast(param_1,0,&geo::Shape::RTTI_Type_Descriptor,
                            &geo::Rect::RTTI_Type_Descriptor,0);
    if (iVar1 == 0) {
      iVar1 = __RTDynamicCast(param_1,0,&geo::Shape::RTTI_Type_Descriptor,
                              &geo::Circle::RTTI_Type_Descriptor,0);
      if (iVar1 == 0) {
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
    iVar1 = FUN_00404350(iVar1);
    iVar1 = iVar1 + 100;
  }
  return iVar1;
}

