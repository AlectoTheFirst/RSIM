// A dialog above the page: a modal overlay with a head, a body and a foot.
import type { ComponentChildren } from "preact";
import { useEffect, useRef } from "preact/hooks";
import { SIZE } from "../theme";
import { Icon } from "./Icon";

/**
 * A modal dialog with its title and the button "Close". Escape, the button
 * "Close" and a press outside the dialog close it. When the dialog closes,
 * the focus goes back to the element that had it when the dialog opened.
 * The element with `autofocus` takes the focus when the dialog opens.
 */
export function Dialog(props: {
  title: ComponentChildren;
  /** The name of the dialog for assistive technology. */
  label: string;
  onClose: () => void;
  /** Content of the head between the title and the button "Close". */
  head?: ComponentChildren;
  /** A row of actions at the foot. */
  foot?: ComponentChildren;
  class?: string;
  children?: ComponentChildren;
}) {
  const box = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    el.showModal();
    return () => {
      el.close();
      if (opener && opener.isConnected) opener.focus();
    };
  }, []);

  return (
    <dialog
      ref={box}
      class={props.class ? `dialog ${props.class}` : "dialog"}
      aria-label={props.label}
      onCancel={(e) => {
        e.preventDefault();
        props.onClose();
      }}
      onKeyDown={(e) => {
        if (e.key !== "Escape" || e.defaultPrevented) return;
        e.preventDefault();
        e.stopPropagation();
        props.onClose();
      }}
      onMouseDown={(e) => {
        if (e.target === box.current) props.onClose();
      }}
    >
      <div class="dialog-box">
        <div class="panel-head">
          <span class="panel-title t-section">{props.title}</span>
          {props.head ?? null}
          <span class="panel-buttons">
            <button type="button" class="icon" aria-label="Close" onClick={props.onClose}>
              <Icon name="close" size={SIZE.iconSmall} />
            </button>
          </span>
        </div>
        <div class="dialog-body">{props.children}</div>
        {props.foot ? <div class="panel-foot group">{props.foot}</div> : null}
      </div>
    </dialog>
  );
}
