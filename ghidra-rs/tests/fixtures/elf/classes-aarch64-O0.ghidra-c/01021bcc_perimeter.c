
/* geo::Rect::perimeter() const */

int __thiscall geo::Rect::perimeter(Rect *this)

{
  return (*(int *)(this + 0xc) + *(int *)(this + 0x10)) * 2;
}

