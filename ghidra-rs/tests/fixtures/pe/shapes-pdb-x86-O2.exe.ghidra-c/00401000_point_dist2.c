
int __cdecl point_dist2(point param_1,point param_2)

{
  return (param_1.y - param_2.y) * (param_1.y - param_2.y) +
         (param_1.x - param_2.x) * (param_1.x - param_2.x);
}

