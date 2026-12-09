
undefined4 * __thiscall FUN_00402fb0(void *this,undefined4 param_1,int param_2)

{
  void *local_10;
  undefined1 *puStack_c;
  undefined4 local_8;
  
  local_8 = 0xffffffff;
  puStack_c = &LAB_004057dd;
  local_10 = ExceptionList;
  ExceptionList = &local_10;
  FUN_00402e60(this,param_1);
  local_8 = 0;
  FUN_00402e00((undefined4 *)((int)this + 8));
  *(undefined ***)this = Widget::vftable;
  *(undefined ***)((int)this + 8) = Widget::vftable;
  *(int *)((int)this + 0x10) = param_2;
  *(int *)((int)this + 0x14) = param_2 * 7;
  ExceptionList = local_10;
  return this;
}

