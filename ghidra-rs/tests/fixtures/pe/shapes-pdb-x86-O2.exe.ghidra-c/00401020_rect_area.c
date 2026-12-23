
int __cdecl rect_area(rect *param_1)

{
  return ((param_1->hi).y - (param_1->lo).y) * ((param_1->hi).x - (param_1->lo).x);
}

