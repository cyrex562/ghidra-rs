
void __thiscall geo::Rect::~Rect(Rect *this)

{
  this->_padding_ = (longlong)&PTR__Shape_1400550d8;
  Shape::live_count = Shape::live_count + -1;
  operator_delete(this);
  return;
}

