
/* geo::Circle::area() const */

int __thiscall geo::Circle::area(Circle *this)

{
  return *(int *)(this + 8) * *(int *)(this + 8) * 3;
}

