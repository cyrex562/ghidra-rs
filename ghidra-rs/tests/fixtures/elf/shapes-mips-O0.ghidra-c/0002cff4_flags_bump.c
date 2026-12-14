
ulonglong flags_bump(uint *param_1)

{
  uint uVar1;
  
  uVar1 = ((*param_1 >> 4 & 0xfff) + 1 & 0xfff) << 4;
  *param_1 = *param_1 & 0xffff000f | uVar1;
  if (4000 < (*param_1 >> 4 & 0xfff)) {
    uVar1 = 0;
    *param_1 = *param_1 & 0xfffffffe;
  }
  return CONCAT44(uVar1,*param_1 >> 4) & 0xffffffff00000fff;
}

