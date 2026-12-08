
undefined4 * __thiscall FUN_004016d0(void *this,byte param_1)

{
  *(undefined ***)this = geo::Shape::vftable;
  DAT_004061d0 = DAT_004061d0 + -1;
  if ((param_1 & 1) != 0) {
    FUN_00402630(this);
  }
  return this;
}

