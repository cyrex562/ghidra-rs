
/* geo::Square::~Square() */

void __thiscall geo::Square::~Square(Square *this)

{
  Shape::live_count = Shape::live_count + -1;
  free(this);
  return;
}

