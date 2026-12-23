
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* DWARF original prototype: char * name(Widget * this) */

char * __thiscall Widget::name(Widget *this)

{
  char *pcVar1;
  Widget *this_local;
  
  if (*(int *)&(this->super_Counted).field_0xc < 1) {
    pcVar1 = "dead";
  }
  else {
    pcVar1 = Named::name(&this->super_Named);
  }
  return pcVar1;
}

