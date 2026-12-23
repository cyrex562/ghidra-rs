
/* WARNING: Struct "Circle": ignoring overlapping field "r_" */
/* DWARF original prototype: void ~Pair(Pair * this) */

void __thiscall Pair::~Pair(Pair *this)

{
  Pair *this_local;
  
  geo::Circle::~Circle(&this->right_);
  geo::Rect::~Rect(&this->left_);
  return;
}

