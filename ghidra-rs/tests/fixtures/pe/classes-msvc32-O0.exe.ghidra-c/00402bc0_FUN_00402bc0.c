
undefined4 * __thiscall FUN_00402bc0(void *this,uint param_1)

{
  size_t sVar1;
  undefined4 uVar2;
  
  sVar1 = (size_t)((ulonglong)param_1 * 8);
  if ((int)((ulonglong)param_1 * 8 >> 0x20) != 0) {
    sVar1 = 0xffffffff;
  }
  uVar2 = FUN_00404610(sVar1);
  *(undefined4 *)this = uVar2;
  *(uint *)((int)this + 4) = param_1;
  *(undefined4 *)((int)this + 8) = 0;
  return this;
}

