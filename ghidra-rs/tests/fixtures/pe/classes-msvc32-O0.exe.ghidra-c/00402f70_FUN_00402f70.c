
undefined4 * __thiscall FUN_00402f70(void *this,undefined4 param_1,undefined4 param_2)

{
  CancellationTokenRegistration_TaskProc(this,param_1,param_2,param_2);
  *(undefined ***)this = geo::Square::vftable;
  *(undefined4 *)((int)this + 0x10) = param_2;
  return this;
}

