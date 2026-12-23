
/* WARNING: Removing unreachable block (ram,0x0040279b) */
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */

int widget_total(int seed)

{
  int iVar1;
  int iVar2;
  int iVar3;
  Widget *this;
  undefined4 extraout_var;
  size_t sVar4;
  int seed_local;
  int r;
  Counted *c;
  Widget *w;
  Named *n;
  
  this = operator_new(0x28);
  Widget::Widget(this,"gadget",seed);
  if (this == (Widget *)0x0) {
    c = (Counted *)0x0;
  }
  else {
    c = &this->super_Counted;
  }
  iVar1 = (*c->_vptr_Counted[2])(c,2);
  iVar2 = (*c->_vptr_Counted[2])(c,3);
  iVar3 = (*(this->super_Named)._vptr_Named[2])(this);
  sVar4 = strlen((char *)CONCAT44(extraout_var,iVar3));
  iVar3 = Widget::tag(this);
  if (c != (Counted *)0x0) {
    (*c->_vptr_Counted[1])(c);
  }
  return iVar3 + iVar1 + iVar2 + (int)sVar4;
}

