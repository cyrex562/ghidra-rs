
/* widget_total(int) */

int widget_total(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  Widget *this;
  char *__s;
  size_t sVar4;
  Widget *local_58;
  
  this = operator_new(0x28);
                    /* try { // try from 01021220 to 0102122b has its CatchHandler @ 01021318 */
  Widget::Widget(this,"gadget",param_1);
  local_58 = (Widget *)0x0;
  if (this != (Widget *)0x0) {
    local_58 = this + 0x10;
  }
  iVar1 = (**(code **)(*(long *)local_58 + 0x10))(local_58,2);
  iVar2 = (**(code **)(*(long *)local_58 + 0x10))(local_58,3);
  __s = (char *)(**(code **)(*(long *)this + 0x10))();
  sVar4 = strlen(__s);
  iVar3 = Widget::tag(this);
  if (local_58 != (Widget *)0x0) {
    (**(code **)(*(long *)local_58 + 8))();
  }
  return iVar1 + iVar2 + (int)sVar4 + iVar3;
}

