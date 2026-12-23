
int point_dist2(point a,point b)

{
  int local_10;
  int iStack_c;
  int local_8;
  int iStack_4;
  
                    /* Unresolved local var: int dx@[???]
                       Unresolved local var: int dy@[???] */
  local_8 = a.x;
  local_10 = b.x;
  iStack_4 = a.y;
  iStack_c = b.y;
  return (local_8 - local_10) * (local_8 - local_10) + (iStack_4 - iStack_c) * (iStack_4 - iStack_c)
  ;
}

