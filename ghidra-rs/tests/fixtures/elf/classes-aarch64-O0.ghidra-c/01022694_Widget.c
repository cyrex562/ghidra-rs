
/* Widget::Widget(char const*, int) */

void __thiscall Widget::Widget(Widget *this,char *param_1,int param_2)

{
  Named::Named((Named *)this,param_1);
                    /* try { // try from 010226c0 to 010226c7 has its CatchHandler @ 0102270c */
  Counted::Counted((Counted *)(this + 0x10));
  *(undefined ***)this = &PTR__Widget_0105bf68;
  *(undefined ***)(this + 0x10) = &PTR__Widget_0105bf98;
  *(int *)(this + 0x1c) = param_2;
  *(int *)(this + 0x20) = param_2 * 7;
  return;
}

