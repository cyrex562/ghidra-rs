
/* geo::Rect::~Rect() */

void __thiscall geo::Rect::~Rect(Rect *this)

{
  Shape::live_count = Shape::live_count + -1;
  free(this);
  return;
}

