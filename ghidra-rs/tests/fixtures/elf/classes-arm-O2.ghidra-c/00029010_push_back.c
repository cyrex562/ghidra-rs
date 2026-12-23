
/* DWARF original prototype: void
   push_back(PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U> * this, Node * *
   Elem) */

void __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U>::push_back
          (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32U> *this,Node **Elem)

{
  Node **dest;
  Node **ppNVar1;
  usize len;
  Node **src;
  
  ppNVar1 = this->Last;
  if (ppNVar1 == this->Cap) {
    src = this->First;
    len = (int)ppNVar1 - (int)src;
                    /* Unresolved local var: size_t S@[???] */
    if (src == this->Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
      dest = malloc(len * 2);
      if (dest == (Node **)0x0) goto LAB_000290ac;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __result@[???]
                       Unresolved local var: size_t __n@[???]
                       Unresolved local var: size_t __count@[???] */
      memmoveFast((____u8)dest,(____u8)src,len);
      this->First = dest;
    }
    else {
      dest = realloc(src,len * 2);
      this->First = dest;
      if (dest == (Node **)0x0) {
LAB_000290ac:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
    ppNVar1 = (Node **)((int)dest + len);
    this->Cap = dest + ((int)len >> 1);
  }
  *ppNVar1 = *Elem;
  this->Last = ppNVar1 + 1;
  return;
}

