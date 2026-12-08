
undefined4 __thiscall FUN_004034d0(void *this,int param_1)

{
  undefined4 local_c;
  
  if (param_1 == 0) {
    local_c = *(undefined4 *)this;
  }
  else {
    local_c = *(undefined4 *)((int)this + 4);
  }
  return local_c;
}

