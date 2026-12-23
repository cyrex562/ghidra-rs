
/* WARNING: Struct "Widget": ignoring overlapping field "seed_" */
/* DWARF original prototype: char * name(Widget * this) */

char * __thiscall Widget::name(Widget *this)

{
  char *pcVar1;
  
  pcVar1 = "dead";
  if (0 < *(int *)&(this->super_Counted).field_0xc) {
    pcVar1 = (this->super_Named).name_;
  }
  return pcVar1;
}

