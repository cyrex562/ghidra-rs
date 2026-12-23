
/* DWARF original prototype: bool operator==(Vec2 * this, Vec2 * o) */

bool __thiscall Vec2::operator==(Vec2 *this,Vec2 *o)

{
  bool bVar1;
  Vec2 *o_local;
  Vec2 *this_local;
  
  if ((this->x == o->x) && (this->y == o->y)) {
    bVar1 = true;
  }
  else {
    bVar1 = false;
  }
  return bVar1;
}

