
undefined4 * __thiscall FUN_00401730(void *this,byte param_1)

{
  *(undefined4 *)((int)this + 0x10) = 0xffffffff;
  *(undefined ***)((int)this + 8) = Counted::vftable;
  *(undefined ***)this = Named::vftable;
  if ((param_1 & 1) != 0) {
    FUN_00402630(this);
  }
  return this;
}

