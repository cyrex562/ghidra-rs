
int point_dist2(point a,point b)

{
  point b_local;
  point a_local;
  int dx;
  int dy;
  
  a_local.x = a.x;
  b_local.x = b.x;
  a_local.y = a.y;
  b_local.y = b.y;
  return (a_local.y - b_local.y) * (a_local.y - b_local.y) +
         (a_local.x - b_local.x) * (a_local.x - b_local.x);
}

