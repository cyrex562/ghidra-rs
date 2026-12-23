
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: void Pair(Pair * this, int a, int b) */

void __thiscall Pair::Pair(Pair *this,int a,int b)

{
  int b_local;
  int a_local;
  Pair *this_local;
  
  geo::Rect::Rect(&this->left_,1,a,a + 1);
  geo::Circle::Circle(&this->right_,2,b);
  return;
}

