// Dev-only annotation toolbar (Agentation). index.astro loads this file only
// under `astro dev`, so builds never include React or the toolbar.
import { createElement, type FunctionComponent } from 'react';
import { createRoot } from 'react-dom/client';
import { Agentation, type AgentationProps } from 'agentation';

const host = document.createElement('div');
host.id = 'agentation-root';
document.body.append(host);
// The shared annotation server; the agent reads notes from it.
const props: AgentationProps = { endpoint: 'http://localhost:4747' };
// The package's component type does not line up with React 19's createElement overloads.
const Toolbar = Agentation as unknown as FunctionComponent<AgentationProps>;
createRoot(host).render(createElement(Toolbar, props));
