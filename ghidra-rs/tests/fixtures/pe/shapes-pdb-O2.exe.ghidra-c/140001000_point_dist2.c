
int __cdecl point_dist2(point param_1,point param_2)

{
  int iVar1;
  int iVar2;
  
  iVar1 = param_1.x - param_2.x;
  iVar2 = param_1.y - param_2.y;
  return iVar1 * iVar1 + iVar2 * iVar2;
}

