
/* namespace_total(int) */

int namespace_total(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar1 = geo::scale(param_1);
  iVar2 = geo::scale(param_1,4);
  iVar3 = geo::scale((long)param_1);
  return iVar3 + iVar1 + iVar2;
}

