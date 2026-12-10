
/* geo::Rect::perimeter() const */

int __thiscall geo::Rect::perimeter(Rect *this)

{
  return (*(int *)(this + 0x10) + *(int *)(this + 0xc)) * 2;
}

