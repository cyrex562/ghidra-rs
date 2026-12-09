
undefined4 * __thiscall FUN_00401490(void *this,int param_1)

{
  *(undefined ***)this = std::exception::vftable;
  *(undefined8 *)((int)this + 4) = 0;
  __std_exception_copy(param_1 + 4,(undefined8 *)((int)this + 4));
  *(undefined ***)this = std::bad_array_new_length::vftable;
  return this;
}

