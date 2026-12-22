
undefined4 catalog_find(char *param_1)

{
  int iVar1;
  undefined4 extraout_v0_hi;
  undefined4 extraout_v0_hi_00;
  undefined4 extraout_v0_hi_01;
  undefined4 uVar2;
  
  iVar1 = strcmp(&catalog,param_1);
  if (CONCAT44(extraout_v0_hi,iVar1) == 0) {
    uVar2 = 0;
  }
  else {
    iVar1 = strcmp(&DAT_00101278,param_1);
    if (CONCAT44(extraout_v0_hi_00,iVar1) == 0) {
      uVar2 = 1;
    }
    else {
      iVar1 = strcmp(s__washer_0010128f + 1,param_1);
      uVar2 = 0xffffffff;
      if (CONCAT44(extraout_v0_hi_01,iVar1) == 0) {
        uVar2 = 2;
      }
    }
  }
  return uVar2;
}

