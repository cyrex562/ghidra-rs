
/* geo::Circle::area() const */

int __thiscall geo::Circle::area(Circle *this)

{
  return *(int *)(this + 0xc) * 3 * *(int *)(this + 0xc);
}

