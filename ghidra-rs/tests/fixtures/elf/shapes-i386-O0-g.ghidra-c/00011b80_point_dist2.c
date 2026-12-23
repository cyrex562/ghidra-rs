
int point_dist2(point a,point b)

{
  int dy;
  int dx;
  point b_local;
  point a_local;
  
  return (a.x - b.x) * (a.x - b.x) + (a.y - b.y) * (a.y - b.y);
}

