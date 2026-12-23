
/* WARNING: Removing unreachable block (ram,0x00010614) */
/* WARNING: Removing unreachable block (ram,0x0001064c) */
/* WARNING: Removing unreachable block (ram,0x00010688) */
/* WARNING: Removing unreachable block (ram,0x00010690) */
/* WARNING: Removing unreachable block (ram,0x0001069c) */
/* WARNING: Removing unreachable block (ram,0x0001067c) */

undefined8 nested_switch(int param_1,uint param_2)

{
  int iVar1;
  uint uVar2;
  
  if (param_1 < 2) {
    uVar2 = param_2;
    if (param_1 == 0) goto LAB_0001069c;
    if (param_1 == 1) {
      iVar1 = 0x13;
      if (param_2 < 3) {
        iVar1 = param_2 + 10;
      }
      return CONCAT44(param_2 + 10,iVar1);
    }
  }
  else {
    if (param_1 == 2) {
      return CONCAT44(param_2,param_2 << 1);
    }
    if (param_1 == 3) {
      return CONCAT44(param_2,param_2 + 0x1e);
    }
    if (param_1 == 5) {
      return CONCAT44(param_2,param_2 - 5);
    }
  }
  uVar2 = 0xffffffff;
LAB_0001069c:
  return CONCAT44(param_2,uVar2);
}

