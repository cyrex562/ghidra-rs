
/* WARNING: Removing unreachable block (ram,0x0040279b) */
/* widget_total(int) */

int widget_total(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  Widget *this;
  char *__s;
  size_t sVar4;
  Widget *local_30;
  
  this = operator_new(0x28);
  Widget::Widget(this,"gadget",param_1);
  if (this == (Widget *)0x0) {
    local_30 = (Widget *)0x0;
  }
  else {
    local_30 = this + 0x10;
  }
  iVar1 = (**(code **)(*(long *)local_30 + 0x10))(local_30,2);
  iVar2 = (**(code **)(*(long *)local_30 + 0x10))(local_30,3);
  __s = (char *)(**(code **)(*(long *)this + 0x10))(this);
  sVar4 = strlen(__s);
  iVar3 = Widget::tag(this);
  if (local_30 != (Widget *)0x0) {
    (**(code **)(*(long *)local_30 + 8))(local_30);
  }
  return iVar3 + iVar1 + iVar2 + (int)sVar4;
}

