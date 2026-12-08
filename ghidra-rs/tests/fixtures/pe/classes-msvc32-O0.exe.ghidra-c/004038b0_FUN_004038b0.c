
uint __thiscall FUN_004038b0(void *this,uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = FUN_00403f60(this);
  uVar2 = FUN_00404120(this);
  if (uVar2 - (uVar1 >> 1) < uVar1) {
  }
  else {
    uVar2 = (uVar1 >> 1) + uVar1;
    if (uVar2 < param_1) {
      uVar2 = param_1;
    }
  }
  return uVar2;
}

