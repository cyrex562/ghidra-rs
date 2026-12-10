
/* Pair::Pair(int, int) */

void __thiscall Pair::Pair(Pair *this,int param_1,int param_2)

{
  geo::Rect::Rect((Rect *)this,1,param_1,param_1 + 1);
                    /* try { // try from 01021924 to 0102192f has its CatchHandler @ 01021940 */
  geo::Circle::Circle((Circle *)(this + 0x18),2,param_2);
  return;
}

