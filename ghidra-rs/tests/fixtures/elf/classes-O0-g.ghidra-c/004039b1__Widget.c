
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* non-virtual thunk to Widget::~Widget() */

void __thiscall Widget::~Widget(Widget *this)

{
  ~Widget((Widget *)&this[-1].super_Counted.count_);
  return;
}

