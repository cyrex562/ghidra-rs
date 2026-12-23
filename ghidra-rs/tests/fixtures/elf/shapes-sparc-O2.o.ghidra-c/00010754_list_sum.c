
/* WARNING: Removing unreachable block (ram,0x00010754) */
/* WARNING: Removing unreachable block (ram,0x00010788) */

undefined8 list_sum(int *param_1)

{
  int iVar1;
  int iVar2;
  
  if (param_1 == (int *)0x0) {
    iVar1 = 0;
  }
  else {
    iVar1 = 0;
    do {
      iVar2 = *param_1;
      param_1 = (int *)param_1[1];
      iVar1 = iVar2 + iVar1;
    } while (param_1 != (int *)0x0);
  }
  return CONCAT44(iVar1,iVar1);
}

