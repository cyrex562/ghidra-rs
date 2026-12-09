
void __thiscall FUN_00403910(void *this,int param_1,int param_2,int param_3)

{
  FUN_00403a50(this);
  FUN_00403390();
  if (*(int *)this != 0) {
    FUN_00401e80();
    FUN_00403fe0(*(void **)this,*(int *)((int)this + 8) - *(int *)this >> 2);
  }
  *(int *)this = param_1;
  *(int *)((int)this + 4) = param_1 + param_2 * 4;
  *(int *)((int)this + 8) = param_1 + param_3 * 4;
  return;
}

