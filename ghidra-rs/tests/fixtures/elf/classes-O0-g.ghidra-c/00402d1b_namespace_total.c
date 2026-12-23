
int namespace_total(int argc)

{
  int iVar1;
  int iVar2;
  long lVar3;
  int argc_local;
  
  iVar1 = geo::scale(argc);
  iVar2 = geo::scale(argc,4);
  lVar3 = geo::scale((long)argc);
  return (int)lVar3 + iVar1 + iVar2;
}

