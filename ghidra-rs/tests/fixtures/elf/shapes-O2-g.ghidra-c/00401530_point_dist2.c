
int point_dist2(point a,point b)

{
  int iVar1;
  int iVar2;
  
  iVar1 = a.x - b.x;
  iVar2 = a.y - b.y;
  return iVar1 * iVar1 + iVar2 * iVar2;
}

